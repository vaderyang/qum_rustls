# Design

`qum_rustls` is a TLS 1.3 library with a rustls-shaped API. Browsers, curl, and other ordinary HTTP clients complete a normal TLS 1.3 handshake with a server built on it. The bytes on the wire are IETF TLS, not a private protocol that merely resembles TLS.

This crate does not wrap or re-export rustls as the handshake engine. `ring` provides X25519, NIST ECDH, AES-GCM, ChaCha20-Poly1305, HKDF, HMAC, and signatures. `rustls-webpki` verifies X.509 paths. `qum` 0.9.0 is used only for raw FIPS 203 ML-KEM-768 (`qum::mlkem`). The hybrid combiner and the TLS key schedule are implemented here. QUM X-Wing, HMAC-SHA3-512, and QUMTLS certificates are not on this path.

TLS 1.3 was specified in RFC 8446 and revised, without a new version number or a new wire encoding, by RFC 9846 (July 2026). The HKDF labels in this crate are the RFC 8446 labels (`tls13 `, `c hs traffic`, `derived`, `exp master`, and the rest). RFC 10024 (August 2026) is the hybrid key-agreement spec. IANA group `X25519MLKEM768` is 4588 (`0x11EC`).

Nothing here is formally verified, and nothing here has had an independent security audit.

## Architecture

```
ClientConfig / ServerConfig
        |
        v
ClientConnection / ServerConnection
        |  read_tls / process_new_packets / write_tls
        v
record layer  -->  handshake state machine  -->  key schedule
        |                    |                        |
        v                    v                        v
   AEAD (ring)          X.509 (webpki)         HKDF (ring)
                        ML-KEM-768 (qum) + X25519 (ring)
```

One `Core` state machine implements both roles. `Stream` and `StreamOwned` drive a socket the way rustls does: write plaintext, pull ciphertext, and complete the handshake before application data is required.

## Record layer

Outer records use the RFC 8446 header: content type, legacy version, and a 16-bit length. Ciphertext records are type `application_data` (23) and legacy version `0x0303`. The AEAD additional data is that five-byte header. The nonce is the traffic IV with the 64-bit sequence number XORed into the last eight bytes. Sequence numbers start at zero for each traffic key.

The inner plaintext is `content || content_type || zeros`. Trailing zeros are padding. The content type is the last non-zero byte. AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 all use a 12-byte nonce and a 16-byte tag.

Incoming plaintext records may use legacy version `0x0301`, `0x0302`, or `0x0303`, because real ClientHello records are often `0x0301`. A `change_cipher_spec` record whose payload is a single `0x01` byte is ignored during the handshake. We also send one, after ClientHello and after ServerHello, which is the middlebox compatibility behavior from RFC 8446 appendix D.4. It is not part of the transcript.

Limits: ciphertext records larger than `2^14 + 256` bytes are rejected. Handshake reassembly is capped at 256 KiB. Application plaintext fragments default to 16 KiB and honor a peer `record_size_limit` when one is present.

## Handshake

TLS 1.3 only. A ClientHello without `supported_versions` containing `0x0304` is rejected. TLS 1.2 cipher suites, even if offered next to TLS 1.3, are ignored.

ClientHello offers:

- `server_name` for a DNS name when `enable_sni` is true (never for an IP address)
- `supported_groups` and a `key_share` for every configured group
- `signature_algorithms`: ECDSA P-256/P-384, RSA-PSS SHA-256/384/512, Ed25519
- `supported_versions`: `0x0304` only
- `application_layer_protocol_negotiation` when configured
- a 32-byte `legacy_session_id`, echoed by the server

Unknown extensions, GREASE values, and unknown groups are skipped. Duplicate extensions are rejected.

ServerHello carries `supported_versions = 0x0304` and the selected `key_share`, and echoes the legacy session id. Its random is rejected and regenerated if it is the HelloRetryRequest sentinel or a downgrade sentinel. The server then installs handshake traffic keys and sends one encrypted flight: EncryptedExtensions, Certificate, CertificateVerify, Finished.

The client checks the certificate path and CertificateVerify, checks Finished, then sends its own Finished under the client handshake key and switches both directions to application keys. The server does the same when that Finished checks out. Application data written before the handshake finishes is buffered (up to 64 KiB by default) and sent only after the handshake completes. There is no 0.5-RTT application data.

`NewSessionTicket` after the handshake is ignored and counted. `KeyUpdate` is a fatal `unexpected_message`. A `CertificateRequest` is rejected; client authentication is not implemented.

Cipher suites, client preference by default (`ignore_client_order == false`, matching rustls):

| Suite | Hash |
| --- | --- |
| `TLS_AES_128_GCM_SHA256` (`0x1301`) | SHA-256 |
| `TLS_AES_256_GCM_SHA384` (`0x1302`) | SHA-384 |
| `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) | SHA-256 |

Groups, in default client offer order:

| Group | Code point | Share |
| --- | --- | --- |
| `X25519MLKEM768` | `0x11EC` | client 1216 bytes, server 1120 bytes |
| `x25519` | `0x001D` | 32 bytes |
| `secp256r1` | `0x0017` | 65-byte uncompressed point |
| `secp384r1` | `0x0018` | 97-byte uncompressed point |

secp384r1 is included because a stock rustls 0.23 client using the ring provider sends only a P-384 key share. Without HelloRetryRequest, a server that cannot accept that share cannot finish the handshake.

ALPN uses the server's list order: the first server protocol the client also offered. If the server has a non-empty ALPN list and the client offered ALPN with no overlap, the server sends `no_application_protocol`.

## Key schedule

RFC 8446 section 7.1, implemented with `ring::hkdf`:

1. Early secret = `HKDF-Extract(zeros, zeros)` (no PSK).
2. Handshake secret = `HKDF-Extract(Derive-Secret(early, "derived", ""), shared_secret)`.
3. Client and server handshake traffic secrets from the transcript hash of ClientHello through ServerHello.
4. Main secret = `HKDF-Extract(Derive-Secret(handshake, "derived", ""), zeros)`.
5. Application traffic secrets and the exporter secret from the transcript hash through the server Finished. The client Finished is not included.

`Derive-Secret` uses `Transcript-Hash(messages)`. An empty message list hashes to `Hash("")`, which is not an empty HKDF context. Traffic keys, IVs, and finished keys use an empty context. `"tls13 "` is prepended inside `HKDF-Expand-Label`. Finished verify data is `HMAC(finished_key, transcript_hash)`, compared in constant time.

`export_keying_material` implements the TLS 1.3 exporter (RFC 8446 section 7.5). `None` and `Some(&[])` both hash as an empty context, which matches the RFC 9846 clarification.

The RFC 8448 simple 1-RTT trace is a unit test: handshake secrets, the server handshake record's AES-128-GCM decryption, application secrets, and the exporter secret.

## X25519MLKEM768

RFC 10024 section 4, not X-Wing:

- Client share: ML-KEM-768 encapsulation key (1184) || X25519 public key (32).
- Server share: ML-KEM-768 ciphertext (1088) || X25519 public key (32).
- Shared secret: ML-KEM-768 shared secret (32) || X25519 shared secret (32).

That 64-byte concatenation is the `(EC)DHE` input to the normal TLS 1.3 handshake secret. There is no SHAKE or SHA3 combiner and no `qumtls1 ` label.

`qum::mlkem::encaps` performs the FIPS 203 section 7.2 encapsulation-key check and returns `InvalidKey` for a non-canonical key. The server turns that into `illegal_parameter`. Decapsulation failure of our own key is `internal_error`. An all-zero X25519 shared secret is rejected. The obsolete `X25519Kyber768Draft00` code point (`0x6399`) is not recognized.

OpenSSL 3.0 cannot speak this group. Interop was run against OpenSSL 3.5.10 (`Negotiated TLS1.3 group: X25519MLKEM768`) in both directions. System OpenSSL 3.0, curl, and rustls 0.23 cover the classical groups.

## Certificates

The certificate path is WebPKI X.509, verified by `rustls-webpki` with the ring signature set:

- chain signatures: the crate's `ALL_VERIFICATION_ALGS` (ECDSA P-256/P-384, Ed25519, RSA PKCS#1 and RSA-PSS)
- end-entity name: DNS SAN or IP SAN, not the subject CN
- extended key usage: `serverAuth` when the EKU extension is present
- time: `UnixTime::now()`
- revocation, OCSP, and SCTs: not checked

`CertificateVerify` is signed over the 64 `0x20` bytes, the context string `TLS 1.3, server CertificateVerify`, a `0x00` separator, and the transcript hash. RSA PKCS#1 is not accepted for that signature. The server signs with the first peer `signature_algorithms` entry its key can produce: ECDSA P-256, ECDSA P-384, or RSA-PSS. Private keys may be PKCS#8, PKCS#1, or SEC1. `with_single_cert` rejects a key that does not match the end-entity certificate.

Trust anchors are owned `rustls_pki_types::TrustAnchor` values. `webpki-roots` is not a dependency; callers add `TLS_SERVER_ROOTS` themselves.

## rustls API map

Implemented, with the rustls 0.23 call shape:

| API | Notes |
| --- | --- |
| `ServerConfig::builder().with_no_client_auth().with_single_cert` | Single chain for every SNI. |
| `ClientConfig::builder().with_root_certificates().with_no_client_auth` | Returns `ClientConfig`, not `Result`. |
| `ClientConnection::new(Arc<ClientConfig>, ServerName<'static>)` | |
| `ServerConnection::new(Arc<ServerConfig>)` | |
| `read_tls`, `write_tls`, `process_new_packets` | `process_new_packets` returns `IoState`. After an error it keeps returning that error. A queued fatal alert can still be written. |
| `reader`, `writer` | `reader` returns `Ok(0)` when no plaintext is buffered. Early plaintext is buffered until the handshake completes. |
| `wants_read`, `wants_write`, `is_handshaking` | |
| `complete_io` | |
| `Stream`, `StreamOwned` | Public `conn` and `sock` fields. |
| `peer_certificates`, `alpn_protocol`, `protocol_version` | Version is `TLSv1_3` once a suite is chosen. |
| `negotiated_cipher_suite` | Returns `SupportedCipherSuite`, a concrete value with `.suite()`. Not rustls's `CryptoProvider` enum. |
| `negotiated_key_exchange_group` | Returns `Option<NamedGroup>`, not `&dyn SupportedKxGroup`. |
| `ServerConnection::server_name` | SNI host, if the client sent one. |
| `handshake_kind` | Always `Full` once a suite is selected. |
| `send_close_notify`, `set_buffer_limit` | |
| `tls13_tickets_received` | Count of ignored tickets. |
| `export_keying_material` | TLS 1.3 exporter only. |
| `RootCertStore::{empty, add, add_parsable_certificates}` and `Extend<TrustAnchor>` | `add` returns this crate's `Error`, not `webpki::Error`. |
| `ServerConfig` fields `alpn_protocols`, `max_fragment_size`, `ignore_client_order` | |
| `cipher_suites`, `groups` | Public fields on both configs. This replaces `CryptoProvider`. |
| `ClientConfig` fields `alpn_protocols`, `enable_sni`, `max_fragment_size` | |
| `pki_types` | Re-export of `rustls_pki_types`. |
| `Error`, `CertificateError`, `AlertDescription`, `CipherSuite`, `NamedGroup`, `ProtocolVersion` | `Error` is `#[non_exhaustive]` and is not variant-compatible with `rustls::Error`. |

Deliberate gaps, not present in v0.1:

- `CryptoProvider`, `builder_with_provider`, and custom cipher/group objects
- `with_single_cert_with_ocsp`, `with_cert_resolver`, and SNI-based certificate selection
- `with_client_cert_verifier`, `with_client_auth_cert`, and any other mTLS API
- `dangerous()` and custom certificate verifiers
- `Acceptor`, `LazyConfig`, `unbuffered`, `KernelConnection`, QUIC, and ECH
- `early_data`, `is_early_data_accepted`, session caches, ticketers, and resumption
- `refresh_traffic_keys` (calling the missing method is not possible; `KeyUpdate` on the wire is fatal)
- `ClientConnection::new_with_alpn` (set `ClientConfig::alpn_protocols` instead)
- `log` integration (`QUM_RUSTLS_TRACE=1` prints coarse progress to stderr)
- FIPS mode claims

Setting `ignore_client_order` uses this crate's default preference: AES-128-GCM, then AES-256-GCM, then ChaCha20-Poly1305, and the group list above. rustls's default provider prefers AES-256-GCM first. The default here follows the client's order, so the preference list only matters when `ignore_client_order` is set.

## Threat model notes

The intended adversary is a network attacker who can read, insert, replay, and modify packets. The handshake is meant to give TLS 1.3's usual properties for a full handshake: server authentication via WebPKI, confidentiality and integrity of application data, and forward secrecy from ephemeral key shares.

Out of scope for v0.1, and not claimed:

- 0-RTT, and therefore any replay defense for early data
- session resumption and ticket privacy
- client authentication
- revocation (OCSP, CRLs) and Certificate Transparency
- HelloRetryRequest (a client that does not send a usable key share cannot connect)
- KeyUpdate and the RFC 9846 key-usage limits; a very long-lived connection is not rotated
- side-channel resistance of the handshake code itself (`ring` and `qum` own their primitives; MAC compare for Finished is constant time; record padding is accepted but we do not add cover padding)
- downgrade to TLS 1.2, which this server refuses rather than negotiates
- formal verification or an audit

Key shares are generated fresh per connection (RFC 9846 forbids reuse). An all-zero X25519 result is rejected. Decrypt failures become `bad_record_mac`.

## v0.1 scope

In scope:

- TLS 1.3 full handshake, both roles
- AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
- X25519, secp256r1, secp384r1, and X25519MLKEM768
- SNI, ALPN, dummy CCS, record size limit (received)
- X.509 server authentication and TLS 1.3 CertificateVerify
- the rustls-shaped I/O API listed above
- ignoring NewSessionTicket

Named, and deferred:

- session resumption and session tickets (tickets are skipped, not stored)
- 0-RTT / early data
- KeyUpdate and automatic traffic-key rotation
- client authentication / mTLS
- HelloRetryRequest
- OCSP stapling, CRLs, and SCTs
- post-handshake client authentication
- certificate compression, ECH, and QUIC
- PSK and external PSK
- the pure ML-KEM groups (`MLKEM768` = 513) and the other RFC 10024 hybrids (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)
- the obsolete Kyber draft group `X25519Kyber768Draft00`
