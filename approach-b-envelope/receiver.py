import argparse
import hashlib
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
from shared.framing import recvall, recv_json, send_json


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


def perform_handshake(conn, receiver_private_key, sender_public_key) -> tuple[bytes, dict]:
    receiver_eph_private = x25519.X25519PrivateKey.generate()
    receiver_eph_public = raw_x25519_public(receiver_eph_private.public_key())
    receiver_nonce = os.urandom(16)
    receiver_signature = receiver_private_key.sign(
        b"receiver-hello-v1" + receiver_eph_public + receiver_nonce
    )
    send_json(
        conn,
        {
            "type": "receiver-hello-v1",
            "ephemeral_public": b64encode(receiver_eph_public),
            "nonce": b64encode(receiver_nonce),
            "signature": b64encode(receiver_signature),
        },
    )

    sender_hello = recv_json(conn)
    if sender_hello.get("type") != "sender-hello-v1":
        raise ValueError("unexpected sender hello")
    sender_eph_public = b64decode(sender_hello["ephemeral_public"])
    sender_nonce = b64decode(sender_hello["nonce"])
    metadata = sender_hello["metadata"]
    sender_signature = b64decode(sender_hello["signature"])
    signed_transcript = (
        b"sender-hello-v1"
        + receiver_eph_public
        + receiver_nonce
        + sender_eph_public
        + sender_nonce
        + canonical_json(metadata)
    )
    sender_public_key.verify(sender_signature, signed_transcript)

    sender_x25519_public = x25519.X25519PublicKey.from_public_bytes(sender_eph_public)
    shared_secret = receiver_eph_private.exchange(sender_x25519_public)
    return derive_key(shared_secret, sender_nonce, receiver_nonce, metadata), metadata


def receive_encrypted_file(conn, output_path: Path, key: bytes, metadata: dict) -> None:
    file_size = int(metadata["size"])
    expected_sha256 = str(metadata["sha256"])
    aead = ChaCha20Poly1305(key)
    digest = hashlib.sha256()
    temp_path = output_path.with_suffix(output_path.suffix + ".part")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if temp_path.exists():
        temp_path.unlink()

    received = 0
    index = 0
    start = time.perf_counter()
    try:
        with temp_path.open("wb") as output:
            while received < file_size:
                header = recv_json(conn)
                if header.get("type") != "chunk-v1":
                    raise ValueError("expected encrypted chunk")
                if int(header["index"]) != index or int(header["offset"]) != received:
                    raise ValueError("chunk index or offset is out of order")
                ciphertext = recvall(conn, int(header["ciphertext_len"]))
                plaintext = aead.decrypt(chunk_nonce(index), ciphertext, chunk_aad(header))
                if len(plaintext) != int(header["plaintext_len"]):
                    raise ValueError("decrypted chunk length does not match header")
                output.write(plaintext)
                digest.update(plaintext)
                received += len(plaintext)
                index += 1

        done = recv_json(conn)
        if done.get("type") != "done-v1" or int(done.get("chunks", -1)) != index:
            raise ValueError("missing or invalid final transfer marker")
        actual_sha256 = digest.hexdigest()
        if received != file_size or actual_sha256 != expected_sha256:
            raise ValueError(
                f"final verification failed: received={received}, sha256={actual_sha256}"
            )

        temp_path.replace(output_path)
        elapsed = max(time.perf_counter() - start, 0.001)
        print(f"received {received} plaintext bytes in {index} encrypted chunks")
        print(f"sha256 {actual_sha256}")
        print(f"throughput {(received / 1024 / 1024) / elapsed:.2f} MB/s")
    except Exception:
        if temp_path.exists():
            temp_path.unlink()
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description="Receive an application-layer encrypted file.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--receiver-key", type=Path, default=Path("approach-b-envelope/keys/receiver_private.pem")
    )
    parser.add_argument(
        "--sender-pub", type=Path, default=Path("approach-b-envelope/keys/sender_public.pem")
    )
    args = parser.parse_args()

    receiver_private_key = load_private_key(args.receiver_key)
    sender_public_key = load_public_key(args.sender_pub)
    with socket.create_server((args.host, args.port), reuse_port=False) as server:
        print(f"envelope receiver listening on {args.host}:{args.port}")
        conn, peer = server.accept()
        with conn:
            print(f"accepted TCP connection from {peer}")
            key, metadata = perform_handshake(conn, receiver_private_key, sender_public_key)
            print(f"sender authenticated; receiving {metadata['size']} bytes")
            receive_encrypted_file(conn, args.out, key, metadata)


if __name__ == "__main__":
    main()
