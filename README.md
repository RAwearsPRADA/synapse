# Secure Channel — Research Implementation of an Encrypted Transport Protocol

A client–server system with end-to-end traffic encryption, built from scratch to deeply study network cryptography and the internals of modern security protocols.

## What I built

- Implemented **X25519 Diffie-Hellman key exchange** between the client (C) and the server (Rust)
- Configured **AEAD encryption (ChaCha20-Poly1305)** for payload protection
- Studied the **TLS 1.3 architecture**: ClientHello structure, handshake, session key derivation
- Analyzed **JA3 fingerprints** and traffic analysis methods (DPI)
- Investigated threat models of modern network protocols

## How it works

1. The client and server perform an **X25519** key exchange and derive a shared session key
2. Outgoing packets are encrypted with **ChaCha20-Poly1305** (AEAD: confidentiality + integrity)
3. The client sends the encrypted packets over the channel
4. The server (Rust, tokio) decrypts the packets and forwards the requests to the target resources
