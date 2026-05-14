import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shared.hashing import sha256_file


def main() -> None:
    parser = argparse.ArgumentParser(description="Print the SHA-256 digest of a file.")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()

    print(sha256_file(args.path), args.path)


if __name__ == "__main__":
    main()
