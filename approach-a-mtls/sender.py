import argparse
import socket
import ssl
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shared.framing import recv_json, send_json
from shared.hashing import DEFAULT_CHUNK_SIZE, sha256_file


def build_context(ca_cert: Path, sender_cert: Path, sender_key: Path) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_cert))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(sender_cert), keyfile=str(sender_key))
    return context


def send_file(conn, input_path: Path) -> None:
    file_size = input_path.stat().st_size
    file_hash = sha256_file(input_path)
    send_json(
        conn,
        {
            "type": "cmpe272-mtls-file-v1",
            "name": input_path.name,
            "size": file_size,
            "sha256": file_hash,
            "chunk_size": DEFAULT_CHUNK_SIZE,
        },
    )

    sent = 0
    start = time.perf_counter()
    with input_path.open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(DEFAULT_CHUNK_SIZE), b""):
            conn.sendall(chunk)
            sent += len(chunk)

    elapsed = max(time.perf_counter() - start, 0.001)
    print(f"sent {sent} bytes")
    print(f"sha256 {file_hash}")
    print(f"throughput {(sent / 1024 / 1024) / elapsed:.2f} MB/s")


def main() -> None:
    parser = argparse.ArgumentParser(description="Send a file over mutually authenticated TLS.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--ca-cert", type=Path, default=Path("approach-a-mtls/certs/ca_cert.pem"))
    parser.add_argument("--cert", type=Path, default=Path("approach-a-mtls/certs/sender_cert.pem"))
    parser.add_argument("--key", type=Path, default=Path("approach-a-mtls/certs/sender_key.pem"))
    args = parser.parse_args()

    context = build_context(args.ca_cert, args.cert, args.key)
    with socket.create_connection((args.host, args.port)) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname=args.host) as conn:
            ready = recv_json(conn)
            if ready.get("type") != "receiver-ready-v1":
                raise ValueError("receiver did not send ready frame")
            send_file(conn, args.file)


if __name__ == "__main__":
    main()
