from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shared.crypto_utils import write_private_key, write_public_key


ROOT = Path(__file__).resolve().parents[1]
KEY_DIR = ROOT / "approach-b-envelope" / "keys"


def write_keypair(name: str) -> None:
    private_key = ed25519.Ed25519PrivateKey.generate()
    write_private_key(KEY_DIR / f"{name}_private.pem", private_key)
    write_public_key(KEY_DIR / f"{name}_public.pem", private_key.public_key())


def main() -> None:
    write_keypair("sender")
    write_keypair("receiver")
    print(f"wrote demo signing keys to {KEY_DIR}")


if __name__ == "__main__":
    main()
