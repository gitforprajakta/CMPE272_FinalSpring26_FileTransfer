import argparse
import os
import socket
import struct
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shared.crypto_utils import b64decode, b64encode, canonical_json, load_private_key, load_public_key
from shared.framing import recv_json, send_json
from shared.hashing import DEFAULT_CHUNK_SIZE, sha256_file


def raw_x25519_public(key: x25519.X25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def derive_key(shared_secret: bytes, sender_nonce: bytes, receiver_nonce: bytes, metadata: dict) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=sender_nonce + receiver_nonce,
        info=b"cmpe272-envelope-v1" + canonical_json(metadata),
    ).derive(shared_secret)


def chunk_nonce(index: int) -> bytes:
    return struct.pack("!IQ", 0, index)


def chunk_aad(header: dict) -> bytes:
    authenticated_header = {
        "type": header["type"],
        "index": header["index"],
        "offset": header["offset"],
        "plaintext_len": header["plaintext_len"],
    }
    return b"cmpe272-envelope-chunk-v1" + canonical_json(authenticated_header)


def perform_handshake(conn, input_path: Path, sender_private_key, receiver_public_key) -> tuple[bytes, dict]:
    receiver_hello = recv_json(conn)
    if receiver_hello.get("type") != "receiver-hello-v1":
        raise ValueError("unexpected receiver hello")

    receiver_eph_public = b64decode(receiver_hello["ephemeral_public"])
    receiver_nonce = b64decode(receiver_hello["nonce"])
    receiver_signature = b64decode(receiver_hello["signature"])
    receiver_public_key.verify(
        receiver_signature,
        b"receiver-hello-v1" + receiver_eph_public + receiver_nonce,
    )

    sender_eph_private = x25519.X25519PrivateKey.generate()
    sender_eph_public = raw_x25519_public(sender_eph_private.public_key())
    sender_nonce = os.urandom(16)
    metadata = {
        "name": input_path.name,
        "size": input_path.stat().st_size,
        "sha256": sha256_file(input_path),
        "chunk_size": DEFAULT_CHUNK_SIZE,
    }
    signed_transcript = (
        b"sender-hello-v1"
        + receiver_eph_public
        + receiver_nonce
        + sender_eph_public
        + sender_nonce
        + canonical_json(metadata)
    )
    signature = sender_private_key.sign(signed_transcript)
    send_json(
        conn,
        {
            "type": "sender-hello-v1",
            "ephemeral_public": b64encode(sender_eph_public),
            "nonce": b64encode(sender_nonce),
            "metadata": metadata,
            "signature": b64encode(signature),
        },
    )

    receiver_x25519_public = x25519.X25519PublicKey.from_public_bytes(receiver_eph_public)
    shared_secret = sender_eph_private.exchange(receiver_x25519_public)
    return derive_key(shared_secret, sender_nonce, receiver_nonce, metadata), metadata


def send_encrypted_file(conn, input_path: Path, key: bytes) -> None:
    aead = ChaCha20Poly1305(key)
    sent = 0
    index = 0
    start = time.perf_counter()

    with input_path.open("rb") as file_obj:
        while True:
            plaintext = file_obj.read(DEFAULT_CHUNK_SIZE)
            if not plaintext:
                break
            header = {
                "type": "chunk-v1",
                "index": index,
                "offset": sent,
                "plaintext_len": len(plaintext),
            }
            ciphertext = aead.encrypt(chunk_nonce(index), plaintext, chunk_aad(header))
            header["ciphertext_len"] = len(ciphertext)
            send_json(conn, header)
            conn.sendall(ciphertext)
            sent += len(plaintext)
            index += 1

    send_json(conn, {"type": "done-v1", "chunks": index})
    elapsed = max(time.perf_counter() - start, 0.001)
    print(f"sent {sent} plaintext bytes in {index} encrypted chunks")
    print(f"throughput {(sent / 1024 / 1024) / elapsed:.2f} MB/s")


def main() -> None:
    parser = argparse.ArgumentParser(description="Send an application-layer encrypted file.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument(
        "--sender-key", type=Path, default=Path("approach-b-envelope/keys/sender_private.pem")
    )
    parser.add_argument(
        "--receiver-pub", type=Path, default=Path("approach-b-envelope/keys/receiver_public.pem")
    )
    args = parser.parse_args()

    sender_private_key = load_private_key(args.sender_key)
    receiver_public_key = load_public_key(args.receiver_pub)
    with socket.create_connection((args.host, args.port)) as conn:
        key, metadata = perform_handshake(conn, args.file, sender_private_key, receiver_public_key)
        print(f"receiver authenticated; sending {metadata['size']} bytes")
        send_encrypted_file(conn, args.file, key)


if __name__ == "__main__":
    main()
