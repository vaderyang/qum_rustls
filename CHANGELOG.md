# Changelog

## 0.1.0

First implementation of `qum_rustls`.

- TLS 1.3 client and server with a rustls-shaped configuration and I/O API.
- Cipher suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, and `TLS_CHACHA20_POLY1305_SHA256`.
- Groups X25519, secp256r1, secp384r1, and X25519MLKEM768 (RFC 10024, code point 4588). ML-KEM-768 comes from `qum::mlkem`; the hybrid concatenation and the TLS key schedule are local.
- X.509 server authentication through `rustls-webpki`, plus SNI and ALPN.
- RFC 8448 key-schedule test, in-memory handshakes, and interop with OpenSSL, curl, rustls, and OpenSSL 3.5.10 for the hybrid group.

Not in this version: resumption, 0-RTT, KeyUpdate, client authentication, HelloRetryRequest, OCSP, and SCTs. See `DESIGN.md`.
