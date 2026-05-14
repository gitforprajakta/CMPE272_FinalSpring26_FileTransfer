import json
import struct
from typing import Any


MAX_JSON_FRAME = 1024 * 1024


def recvall(sock, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("connection closed before expected bytes arrived")
        data.extend(chunk)
    return bytes(data)


def send_json(sock, message: dict[str, Any]) -> None:
    payload = json.dumps(message, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(payload) > MAX_JSON_FRAME:
        raise ValueError("JSON frame is too large")
    sock.sendall(struct.pack("!I", len(payload)))
    sock.sendall(payload)


def recv_json(sock) -> dict[str, Any]:
    raw_length = recvall(sock, 4)
    (length,) = struct.unpack("!I", raw_length)
    if length > MAX_JSON_FRAME:
        raise ValueError("JSON frame is too large")
    payload = recvall(sock, length)
    message = json.loads(payload.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("JSON frame must contain an object")
    return message
