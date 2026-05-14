# Design

## Approach A: Mutually Authenticated TLS Streaming

Architecture:

```text
sender.py --TLS 1.2+ with client cert--> receiver.py
```

The receiver runs a TCP server wrapped in Python `ssl`. The server requires a client certificate signed by the local demo CA. The sender verifies the receiver certificate against the same CA. File bytes are streamed inside the TLS session in 1 MiB chunks.

Algorithms and parameters:

- Authentication: X.509 certificates signed by a local CA.
- Transport security: Python `ssl` with TLS 1.2 or newer.
- Integrity inside the channel: TLS record authentication.
- End-to-end file verification: SHA-256 of plaintext.
- Chunk size: 1 MiB.

Key management:

`scripts/generate_certs.py` creates a local CA, a receiver server certificate, and a sender client certificate. Private keys are generated locally and ignored by git.

Framing:

The sender sends a length-prefixed JSON header containing filename, file size, chunk size, and plaintext SHA-256. The receiver then reads exactly that many bytes, hashes the temporary file, and renames it only if the hash matches.

Threat response:

| Threat | CIAA bucket | Response |
| --- | --- | --- |
| Passive eavesdropper records the stream | Confidentiality | TLS encrypts the entire file stream. File bytes are ciphertext on the wire. |
| MITM modifies bytes | Integrity | TLS record authentication fails, or the final SHA-256 check fails before rename. |
| Attacker spoofs sender or receiver | Authenticity | Both sides verify certificates signed by the demo CA. Missing or wrong certs fail the handshake. |
| Replay of an earlier transfer | Integrity / Authenticity | TLS uses a fresh handshake and session keys. The receiver also validates exact size and plaintext hash. |
| Connection drops at 80% | Availability | TCP retries ordinary packet loss. If the connection dies, the receiver deletes the `.part` file and never accepts it as final. |
| Untrusted intermediary | Confidentiality / Integrity | Not used in this design. Any network observer only sees TLS ciphertext. |

## Approach B: Signed Encrypted Envelope over TCP

Architecture:

```text
sender.py --plain TCP carrying signed key exchange + AEAD chunks--> receiver.py
```

This design does not depend on TLS. The receiver first sends a signed X25519 ephemeral public key. The sender verifies it using the receiver's pre-distributed Ed25519 public key, signs its own ephemeral public key and file metadata, and sends that to the receiver. Both sides derive a fresh 256-bit session key with HKDF-SHA256. Each file chunk is encrypted with ChaCha20-Poly1305.

Algorithms and parameters:

- Long-term identity keys: Ed25519.
- Ephemeral key exchange: X25519.
- Key derivation: HKDF-SHA256, 32-byte output.
- AEAD: ChaCha20-Poly1305.
- Nonce: 96-bit value derived from the chunk counter under a fresh session key.
- End-to-end file verification: SHA-256 of plaintext.
- Chunk size: 1 MiB.

Key management:

`scripts/generate_keys.py` creates local sender and receiver Ed25519 signing keys. Each side is configured with its own private key and the peer's public key. Private keys are generated locally and ignored by git.

Framing:

The handshake and chunk headers use length-prefixed JSON. Chunk metadata includes chunk index, byte offset, and plaintext length. That metadata is included as AEAD associated data, so tampering with the header causes decryption failure. Ciphertext follows each header.

Threat response:

| Threat | CIAA bucket | Response |
| --- | --- | --- |
| Passive eavesdropper records the stream | Confidentiality | File chunks are encrypted with ChaCha20-Poly1305 under a session key derived from X25519. |
| MITM modifies bytes | Integrity | AEAD tag verification fails for modified ciphertext or modified authenticated chunk metadata. |
| Attacker spoofs sender or receiver | Authenticity | Both ephemeral handshakes are signed with Ed25519 and verified against pre-distributed peer public keys. |
| Replay of an earlier transfer | Integrity / Authenticity | The receiver contributes a fresh nonce and ephemeral X25519 key. Replayed sender data cannot derive the new session key. |
| Connection drops at 80% | Availability | The receiver writes only to `.part`; incomplete transfer or missing final marker deletes the partial file. |
| Untrusted intermediary | Confidentiality / Integrity | A broker could store only ciphertext and signed metadata. It never receives plaintext or long-term private keys. |

## CIAA Summary

| Property | Approach A | Approach B |
| --- | --- | --- |
| Confidentiality | TLS encryption | ChaCha20-Poly1305 encrypted chunks |
| Integrity | TLS records + final SHA-256 | AEAD tags + final SHA-256 |
| Authenticity | Mutual X.509 certificates | Mutual Ed25519 signatures |
| Availability | TCP retransmission + fail-safe partial handling | TCP retransmission + fail-safe partial handling |
