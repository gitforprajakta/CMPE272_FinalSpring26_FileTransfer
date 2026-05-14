import argparse
from pathlib import Path


CHUNK_SIZE = 1024 * 1024


def generate_zero_file(path: Path, size_gb: int) -> None:
    total_chunks = size_gb * 1024
    block = b"\0" * CHUNK_SIZE
    with path.open("wb") as file_obj:
        for _ in range(total_chunks):
            file_obj.write(block)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a local test file without committing it.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--size-gb", type=int, default=4)
    args = parser.parse_args()

    generate_zero_file(args.path, args.size_gb)
    print(f"generated {args.size_gb} GB file at {args.path}")


if __name__ == "__main__":
    main()
