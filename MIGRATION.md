# Migrating from rustls

`qum_rustls` follows the rustls 0.23 server and client shape closely enough for a typical TLS terminator to switch crates. It is not source-compatible with every rustls API. This page is the list.

## A server

rustls:

```rust
let config = rustls::ServerConfig::builder()
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
```

This crate:

```rust
let config = qum_rustls::ServerConfig::builder()
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
```

`CertificateDer`, `PrivateKeyDer`, and `ServerName` are the `rustls_pki_types` types, re-exported at `qum_rustls::pki_types`. PEM loading is `CertificateDer::pem_file_iter` and `PrivateKeyDer::from_pem_file`.

After the builder:

```rust
config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
let mut conn = qum_rustls::ServerConnection::new(Arc::new(config))?;
conn.read_tls(&mut sock)?;
conn.process_new_packets()?;
conn.write_tls(&mut sock)?;
```

`StreamOwned::new(conn, sock)` works the same way. `conn.server_name()`, `conn.alpn_protocol()`, `conn.negotiated_cipher_suite()`, and `conn.peer_certificates()` are available after the handshake.

## A client

```rust
let mut roots = qum_rustls::RootCertStore::empty();
roots.add(ca_der)?;
let config = qum_rustls::ClientConfig::builder()
    .with_root_certificates(roots)
    .with_no_client_auth();
let name = qum_rustls::ServerName::try_from("example.com")?.to_owned();
let mut conn = qum_rustls::ClientConnection::new(Arc::new(config), name)?;
```

`RootCertStore::add` returns `qum_rustls::Error`, not `webpki::Error`. Mozilla roots are not bundled. Add `webpki-roots` in the application and extend `roots.roots`, or call `roots.extend(...)`.

## Differences that need a code change

| rustls | Here |
| --- | --- |
| `CryptoProvider`, `builder_with_provider` | Set `config.cipher_suites` and `config.groups`. |
| `negotiated_key_exchange_group()` returns `&dyn SupportedKxGroup` | Returns `Option<NamedGroup>`. |
| `SupportedCipherSuite` is provider-specific | Concrete value. Use `.suite()` for the IANA id. |
| `with_single_cert_with_ocsp` | Not implemented. OCSP is not stapled. |
| `with_cert_resolver` / per-SNI certificates | One chain for every connection. |
| `with_client_cert_verifier`, `with_client_auth_cert` | Not implemented. |
| `dangerous().with_custom_certificate_verifier` | Not implemented. |
| `ClientConnection::new_with_alpn` | Set `ClientConfig::alpn_protocols` before `new`. |
| `early_data()`, session stores, ticketers | Not implemented. `tls13_tickets_received` counts ignored tickets. |
| `refresh_traffic_keys` | Not implemented. A peer `KeyUpdate` is fatal. |
| `Acceptor`, `unbuffered`, QUIC, ECH | Not implemented. |
| `Error` variants | `#[non_exhaustive]` and smaller. Do not match rustls variants exhaustively. |
| `log` crate | Set `QUM_RUSTLS_TRACE=1` for stderr progress. |

`ignore_client_order` exists and defaults to `false`, as in rustls. When it is `true`, this crate prefers AES-128-GCM, then AES-256-GCM, then ChaCha20-Poly1305. rustls's default provider prefers AES-256-GCM first.

HelloRetryRequest is not sent. Clients that put only an unsupported group in `key_share` fail the handshake. The default group list includes X25519MLKEM768, X25519, secp256r1, and secp384r1, which covers current browsers, OpenSSL, curl, and a default rustls 0.23 ring client (that client key-shares only secp384r1).
