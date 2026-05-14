# AI Notes

I used an AI assistant while working on this project. First, I used it to understand the assignment requirements and break them into smaller tasks. Then I used it to compare possible designs for securely transferring a large file over an untrusted network.

## Which parts of each approach did Claude or another AI tool write end-to-end?

For the first approach, the AI helped me build most of the mutual TLS sender and receiver structure. This included the certificate generation script, the sender and receiver command-line programs, and the basic streaming file transfer logic. I reviewed the code and checked that the receiver requires a client certificate and that the sender verifies the receiver certificate.

For the second approach, the AI helped me build the application-level encrypted transfer. This included the signed handshake, X25519 key exchange, HKDF session key derivation, ChaCha20-Poly1305 chunk encryption, and SHA-256 verification. I reviewed the security-related parts carefully, especially nonce generation, chunk authentication, and final file verification.

## Where did Claude propose something insecure or wrong, and how did you catch it?

One insecure pattern I watched for was encryption without proper authentication, such as raw AES-CBC or only checking the file size after transfer. I caught this by comparing the design against the assignment requirements, which specifically require authenticated encryption and SHA-256 verification. The final project uses TLS for Approach A and ChaCha20-Poly1305 for Approach B, so modified data is detected instead of silently accepted.

I also made sure the receiver writes to a temporary `.part` file first. The output file is accepted only after verification succeeds.

## One thing Claude did better than expected, and one thing it did worse

The AI did better than I expected at organizing the project and mapping the CIAA requirements to actual code features. It helped turn the threat model into specific mechanisms like mutual authentication, AEAD encryption, SHA-256 verification, and fail-safe partial files.

It did worse with resumability. The final implementation is fail-safe instead of fully resumable. If a transfer is interrupted, the receiver does not accept the partial file as complete, and the transfer must be restarted.

## If you used other AI tools alongside Claude, what role did each play?

I used Cursor's AI assistant for coding help, debugging, and documentation. I did not use another AI tool separately for a different role.

I made the final design choices, ran the code myself, and verified the transfer using SHA-256 hashes. I am responsible for the final code and the demo results.
