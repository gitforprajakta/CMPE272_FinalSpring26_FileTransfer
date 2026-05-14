import argparse
import socket
import ssl
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shared.framing import recv_json, send_json
from shared.hashing import DEFAULT_CHUNK_SIZE, sha256_file


def receive_file(conn, output_path: Path) -> None:
    header = recv_json(conn)
    if header.get("type") != "cmpe272-mtls-file-v1":
        raise ValueError("unexpected transfer header")

    file_size = int(header["size"])
    expected_sha256 = str(header["sha256"])
    temp_path = output_path.with_suffix(output_path.suffix + ".part")
    if temp_path.exists():
        temp_path.unlink()

    received = 0
    start = time.perf_counter()
    try:
        with temp_path.open("wb") as output:
            while received < file_size:
                chunk = conn.recv(min(DEFAULT_CHUNK_SIZE, file_size - received))
                if not chunk:
                    raise ConnectionError("connection dropped before file was complete")
                output.write(chunk)
                received += len(chunk)

        actual_sha256 = sha256_file(temp_path)
        if actual_sha256 != expected_sha256:
            raise ValueError(
                f"SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
            )

        output_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path.replace(output_path)
        elapsed = max(time.perf_counter() - start, 0.001)
        print(f"received {received} bytes")
        print(f"sha256 {actual_sha256}")
        print(f"throughput {(received / 1024 / 1024) / elapsed:.2f} MB/s")
    except Exception:
        if temp_path.exists():
            temp_path.unlink()
        raise


def build_context(ca_cert: Path, receiver_cert: Path, receiver_key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca_cert))
    context.load_cert_chain(certfile=str(receiver_cert), keyfile=str(receiver_key))
    return context


def main() -> None:
    parser = argparse.ArgumentParser(description="Receive a file over mutually authenticated TLS.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--ca-cert", type=Path, default=Path("approach-a-mtls/certs/ca_cert.pem"))
    parser.add_argument(
        "--cert", type=Path, default=Path("approach-a-mtls/certs/receiver_cert.pem")
    )
    parser.add_argument("--key", type=Path, default=Path("approach-a-mtls/certs/receiver_key.pem"))
    args = parser.parse_args()

    context = build_context(args.ca_cert, args.cert, args.key)
    with socket.create_server((args.host, args.port), reuse_port=False) as server:
        print(f"mTLS receiver listening on {args.host}:{args.port}")
        raw_conn, peer = server.accept()
        with raw_conn:
            with context.wrap_socket(raw_conn, server_side=True) as conn:
                peer_cert = conn.getpeercert()
                if not peer_cert:
                    raise ssl.SSLError("client did not present a certificate")
                print(f"accepted authenticated client from {peer}")
                send_json(conn, {"type": "receiver-ready-v1"})
                receive_file(conn, args.out)


if __name__ == "__main__":
    main()
