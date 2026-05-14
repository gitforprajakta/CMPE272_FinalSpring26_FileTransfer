# CMPE 272 Secure File Transfer

This repository contains two distinct secure file-transfer implementations for the final assessment:

- `approach-a-mtls`: mutually authenticated TLS streaming.
- `approach-b-envelope`: signed application-layer key exchange plus AEAD encrypted chunks over plain TCP.

Both approaches stream the file in 1 MiB chunks and verify a final SHA-256 digest before accepting the output file.

## What Is Implemented

- Command-line sender and receiver programs for both approaches.
- Streaming transfer in fixed 1 MiB chunks, so the whole file is not loaded into memory.
- Mutual authentication for both approaches.
- Authenticated encryption for file data in transit.
- SHA-256 verification of the transferred file, not just file-size checking.
- Temporary `.part` output files that are accepted only after verification succeeds.
- Throughput reporting in MB/s during each transfer.
- Forward secrecy through TLS session keys in Approach A and ephemeral X25519 keys in Approach B.

## Demo Setup

```bash
cd "/Users/prajakta/Documents/MSSE Sem-1/CMPE-272/Project Stuff/CMPE272_FinalSpring26_FileTransfer"
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Clean old generated files before the demo:

```bash
setopt NULL_GLOB
rm -f test_4gb.bin received_mtls.bin received_envelope.bin ./*.part ./*.bin.part
rm -f approach-a-mtls/certs/*.pem approach-b-envelope/keys/*.pem
```

Generate fresh demo certificates, signing keys, and the 4 GB test file:

```bash
python scripts/generate_certs.py
python scripts/generate_keys.py
python scripts/generate_test_file.py test_4gb.bin --size-gb 4
python scripts/sha256_file.py test_4gb.bin
```

## Approach A: mTLS Streaming

Terminal 1:

```bash
cd "/Users/prajakta/Documents/MSSE Sem-1/CMPE-272/Project Stuff/CMPE272_FinalSpring26_FileTransfer"
source .venv/bin/activate
python approach-a-mtls/receiver.py --host localhost --port 8443 --out received_mtls.bin
```

Terminal 2:

```bash
cd "/Users/prajakta/Documents/MSSE Sem-1/CMPE-272/Project Stuff/CMPE272_FinalSpring26_FileTransfer"
source .venv/bin/activate
python approach-a-mtls/sender.py test_4gb.bin --host localhost --port 8443
```

Verify:

```bash
source .venv/bin/activate
python scripts/sha256_file.py test_4gb.bin
python scripts/sha256_file.py received_mtls.bin
```

## Approach B: Encrypted Envelope

Terminal 1:

```bash
cd "/Users/prajakta/Documents/MSSE Sem-1/CMPE-272/Project Stuff/CMPE272_FinalSpring26_FileTransfer"
source .venv/bin/activate
python approach-b-envelope/receiver.py --host localhost --port 9443 --out received_envelope.bin
```

Terminal 2:

```bash
cd "/Users/prajakta/Documents/MSSE Sem-1/CMPE-272/Project Stuff/CMPE272_FinalSpring26_FileTransfer"
source .venv/bin/activate
python approach-b-envelope/sender.py test_4gb.bin --host localhost --port 9443
```

Verify:

```bash
source .venv/bin/activate
python scripts/sha256_file.py test_4gb.bin
python scripts/sha256_file.py received_envelope.bin
```

## Failure Behavior

Both receivers write to a `*.part` file first. If authentication, decryption, size verification, or SHA-256 verification fails, the partial file is deleted and the final output filename is not created.

For a quick interruption test, start a receiver and sender, stop the sender before completion, and confirm no final output file remains.
