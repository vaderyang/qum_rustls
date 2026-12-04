use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls_pki_types::{CertificateDer, ServerName};

use crate::codec;
use crate::config::{ClientConfig, ServerConfig};
use crate::crypto::{
    self, cert_verify_message, ct_eq, AppSecrets, ClientShare, KeySchedule, SupportedCipherSuite,
    TrafficKey,
};
use crate::error::{Error, Result};
use crate::msgs::{
    self, find_ext, AlertDescription, NamedGroup, ProtocolVersion, CONTENT_ALERT, CONTENT_APP,
    CONTENT_CCS, CONTENT_HANDSHAKE, EXT_ALPN, EXT_KEY_SHARE, EXT_RECORD_SIZE_LIMIT,
    EXT_SERVER_NAME, EXT_SIGNATURE_ALGORITHMS, EXT_SUPPORTED_GROUPS, EXT_SUPPORTED_VERSIONS,
    HS_CERTIFICATE, HS_CERT_REQUEST, HS_CERT_VERIFY, HS_CLIENT_HELLO, HS_ENCRYPTED_EXTENSIONS,
    HS_FINISHED, HS_KEY_UPDATE, HS_NEW_SESSION_TICKET, HS_SERVER_HELLO, SIG_ECDSA_P256_SHA256,
    SIG_ECDSA_P384_SHA384, SIG_ED25519, SIG_RSA_PSS_SHA256, SIG_RSA_PSS_SHA384, SIG_RSA_PSS_SHA512,
    TLS13,
};

/// Which sort of handshake completed.
///
/// Resumption is not implemented, so the only value is [`HandshakeKind::Full`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeKind {
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    ClientWaitServerHello,
    ClientWaitEe,
    ClientWaitCert,
    ClientWaitCv,
    ClientWaitFinished,
    ServerWaitClientHello,
    ServerWaitFinished,
    Connected,
    Closed,
}

struct Core {
    role: Role,
    state: State,
    transcript: Vec<u8>,
    suite: Option<SupportedCipherSuite>,
    group: Option<NamedGroup>,
    ks: Option<KeySchedule>,
    app: Option<AppSecrets>,
    read_key: Option<TrafficKey>,
    write_key: Option<TrafficKey>,
    incoming: Vec<u8>,
    incoming_pos: usize,
    outgoing: VecDeque<u8>,
    plaintext: VecDeque<u8>,
    hs_buf: Vec<u8>,
    pending_app: Vec<u8>,
    peer_certs: Option<Vec<CertificateDer<'static>>>,
    alpn: Option<Vec<u8>>,
    sni: Option<String>,
    peer_closed: bool,
    alert_sent: bool,
    failed: Option<Error>,
    buffer_limit: usize,
    max_fragment_cfg: Option<usize>,
    peer_record_limit: Option<u16>,
    tickets: u32,
    alpn_protocols: Vec<Vec<u8>>,
    cipher_suites: Vec<SupportedCipherSuite>,
    groups: Vec<NamedGroup>,
    ignore_client_order: bool,
    certs: Vec<CertificateDer<'static>>,
    signer: Option<Arc<crypto::SignerKind>>,
    roots: Option<crate::config::RootCertStore>,
    server_name: Option<ServerName<'static>>,
    enable_sni: bool,
    client_shares: Vec<ClientShare>,
    session_id: Vec<u8>,
}

/// Bytes still queued for `write_tls`, plaintext waiting in `reader`, and
/// whether the peer sent `close_notify`.
#[derive(Debug, Clone, Copy)]
pub struct IoState {
    tls_bytes_to_write: usize,
    plaintext_bytes_to_read: usize,
    peer_has_closed: bool,
}

impl IoState {
    pub fn tls_bytes_to_write(self) -> usize {
        self.tls_bytes_to_write
    }

    pub fn plaintext_bytes_to_read(self) -> usize {
        self.plaintext_bytes_to_read
    }

    pub fn peer_has_closed(self) -> bool {
        self.peer_has_closed
    }
}

/// Reads plaintext produced by [`crate::ServerConnection::process_new_packets`]
/// or [`crate::ClientConnection::process_new_packets`].
///
/// A read of zero means no plaintext is buffered right now. It does not mean
/// the peer closed the connection unless [`IoState::peer_has_closed`] is true.
pub struct Reader<'a> {
    plaintext: &'a mut VecDeque<u8>,
}

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.plaintext.len());
        for (slot, byte) in buf.iter_mut().zip(self.plaintext.drain(..n)) {
            *slot = byte;
        }
        Ok(n)
    }
}

/// Queues plaintext to be encrypted.
///
/// Before the handshake completes, bytes are buffered (up to the buffer
/// limit) and encrypted once the handshake finishes. This matches the rustls
/// `writer` behavior and is not 0.5-RTT application data.
pub struct Writer<'a> {
    conn: &'a mut Core,
}

impl Write for Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.conn.write_app(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Core {
    fn io_state(&self) -> IoState {
        IoState {
            tls_bytes_to_write: self.outgoing.len(),
            plaintext_bytes_to_read: self.plaintext.len(),
            peer_has_closed: self.peer_closed,
        }
    }

    fn max_fragment(&self) -> usize {
        let mut max = 16 * 1024;
        if let Some(limit) = self.peer_record_limit {
            max = max.min((limit as usize).saturating_sub(1).max(1));
        }
        if let Some(limit) = self.max_fragment_cfg {
            if limit > 0 {
                max = max.min(limit);
            }
        }
        max.max(1)
    }

    fn hash_transcript(&self) -> Vec<u8> {
        self.suite
            .expect("cipher suite selected")
            .hash
            .hash(&self.transcript)
    }

    fn fail(&mut self, alert: AlertDescription, err: Error) -> Error {
        if self.failed.is_none() {
            self.send_alert(alert);
            self.failed = Some(err.clone());
            self.state = State::Closed;
        }
        self.failed.clone().unwrap_or(err)
    }

    fn send_alert(&mut self, desc: AlertDescription) {
        if self.alert_sent {
            return;
        }
        self.alert_sent = true;
        let fatal = desc != AlertDescription::CloseNotify;
        let level = if fatal { 2 } else { 1 };
        let payload = [level, desc.as_u8()];
        if self.write_key.is_some() {
            let _ = self.seal_records(CONTENT_ALERT, &payload);
        } else {
            self.queue_plaintext(CONTENT_ALERT, &payload);
        }
        if fatal {
            self.state = State::Closed;
        }
    }

    fn queue_plaintext(&mut self, content_type: u8, content: &[u8]) {
        self.outgoing
            .extend(crypto::plaintext_records(content_type, content));
    }

    fn queue_ccs(&mut self) {
        self.outgoing
            .extend([CONTENT_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }

    fn seal_records(&mut self, content_type: u8, content: &[u8]) -> Result<()> {
        let max = self.max_fragment();
        if content.is_empty() {
            return Ok(());
        }
        let mut produced = Vec::new();
        {
            let key = self.write_key.as_mut().ok_or(Error::EncryptError)?;
            for chunk in content.chunks(max) {
                produced.extend(key.seal(content_type, chunk)?);
            }
        }
        self.outgoing.extend(produced);
        Ok(())
    }

    fn install_handshake_keys(&mut self, shared: &[u8]) -> Result<()> {
        let suite = self.suite.ok_or(Error::General("no suite".into()))?;
        let hash = suite.hash.hash(&self.transcript);
        let ks = KeySchedule::from_shared(suite.hash, shared, &hash)?;
        let (read_secret, write_secret) = match self.role {
            Role::Client => (ks.server_hs.clone(), ks.client_hs.clone()),
            Role::Server => (ks.client_hs.clone(), ks.server_hs.clone()),
        };
        self.read_key = Some(TrafficKey::from_secret(suite, &read_secret)?);
        self.write_key = Some(TrafficKey::from_secret(suite, &write_secret)?);
        self.ks = Some(ks);
        Ok(())
    }

    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        if self.peer_closed {
            return Ok(0);
        }
        let mut buf = [0u8; 8192];
        let n = rd.read(&mut buf)?;
        if self.incoming.len() - self.incoming_pos + n > 256 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incoming TLS buffer limit exceeded",
            ));
        }
        self.incoming.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        if self.outgoing.is_empty() {
            return Ok(0);
        }
        let n = {
            let (front, _) = self.outgoing.as_slices();
            wr.write(front)?
        };
        self.outgoing.drain(..n);
        Ok(n)
    }

    fn process_new_packets(&mut self) -> Result<IoState> {
        if let Some(err) = &self.failed {
            return Err(err.clone());
        }
        self.process_records()?;
        Ok(self.io_state())
    }

    fn process_records(&mut self) -> Result<()> {
        loop {
            if self.failed.is_some() {
                return Err(self.failed.clone().unwrap());
            }
            let available = self.incoming.len() - self.incoming_pos;
            if available < 5 {
                break;
            }
            let start = self.incoming_pos;
            let header = [
                self.incoming[start],
                self.incoming[start + 1],
                self.incoming[start + 2],
                self.incoming[start + 3],
                self.incoming[start + 4],
            ];
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if len > 16 * 1024 + 256 {
                return Err(self.fail(
                    AlertDescription::RecordOverflow,
                    Error::PeerMisbehaved("record too large"),
                ));
            }
            if available < 5 + len {
                break;
            }
            let payload = self.incoming[start + 5..start + 5 + len].to_vec();
            self.incoming_pos = start + 5 + len;
            if self.incoming_pos > 8 * 1024 && self.incoming_pos * 2 > self.incoming.len() {
                self.incoming.drain(..self.incoming_pos);
                self.incoming_pos = 0;
            }
            self.handle_record(header, payload)?;
        }
        Ok(())
    }

    fn handle_record(&mut self, header: [u8; 5], mut payload: Vec<u8>) -> Result<()> {
        let version = u16::from_be_bytes([header[1], header[2]]);
        if !(0x0301..=0x0303).contains(&version) {
            return Err(self.fail(
                AlertDescription::ProtocolVersion,
                Error::PeerIncompatible("unsupported record version"),
            ));
        }
        match header[0] {
            CONTENT_CCS => {
                if self.state == State::Connected || self.state == State::Closed {
                    return Err(self.fail(
                        AlertDescription::UnexpectedMessage,
                        Error::InappropriateMessage,
                    ));
                }
                if payload.as_slice() != [0x01] {
                    return Err(self.fail(
                        AlertDescription::UnexpectedMessage,
                        Error::PeerMisbehaved("invalid change_cipher_spec"),
                    ));
                }
                Ok(())
            }
            CONTENT_ALERT if self.read_key.is_none() => self.handle_alert(&payload),
            CONTENT_HANDSHAKE if self.read_key.is_none() => self.push_handshake(&payload),
            CONTENT_APP => {
                if self.read_key.is_none() {
                    return Err(self.fail(
                        AlertDescription::UnexpectedMessage,
                        Error::InappropriateMessage,
                    ));
                }
                let n = match self.read_key.as_mut().unwrap().open(&header, &mut payload) {
                    Ok(n) => n,
                    Err(err) => {
                        return Err(self.fail(AlertDescription::BadRecordMac, err));
                    }
                };
                let (content, inner) = match crypto::unpad(&payload[..n]) {
                    Ok(v) => v,
                    Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
                };
                let content = content.to_vec();
                self.dispatch_inner(inner, &content)
            }
            CONTENT_ALERT => self.handle_alert(&payload),
            _ => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            )),
        }
    }

    fn dispatch_inner(&mut self, content_type: u8, content: &[u8]) -> Result<()> {
        match content_type {
            CONTENT_HANDSHAKE => self.push_handshake(content),
            CONTENT_APP => {
                if self.state != State::Connected {
                    return Err(self.fail(
                        AlertDescription::UnexpectedMessage,
                        Error::InappropriateMessage,
                    ));
                }
                self.plaintext.extend(content);
                Ok(())
            }
            CONTENT_ALERT => self.handle_alert(content),
            _ => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::PeerMisbehaved("unknown inner content type"),
            )),
        }
    }

    fn handle_alert(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() < 2 {
            return Err(self.fail(
                AlertDescription::DecodeError,
                Error::Decode("truncated alert"),
            ));
        }
        let desc = AlertDescription::from_u8(payload[1]);
        if desc == AlertDescription::CloseNotify {
            self.peer_closed = true;
            return Ok(());
        }
        self.peer_closed = true;
        self.state = State::Closed;
        let err = Error::AlertReceived(desc);
        self.failed = Some(err.clone());
        Err(err)
    }

    fn push_handshake(&mut self, bytes: &[u8]) -> Result<()> {
        if self.hs_buf.len() + bytes.len() > 256 * 1024 {
            return Err(self.fail(
                AlertDescription::DecodeError,
                Error::Decode("handshake too large"),
            ));
        }
        self.hs_buf.extend_from_slice(bytes);
        while self.hs_buf.len() >= 4 {
            let len = codec::u24_at(&self.hs_buf[1..4]);
            if len > 128 * 1024 {
                return Err(self.fail(
                    AlertDescription::DecodeError,
                    Error::Decode("handshake message too large"),
                ));
            }
            if self.hs_buf.len() < 4 + len {
                break;
            }
            let msg: Vec<u8> = self.hs_buf.drain(..4 + len).collect();
            self.on_handshake(&msg)?;
            if self.failed.is_some() {
                return Err(self.failed.clone().unwrap());
            }
        }
        Ok(())
    }

    fn on_handshake(&mut self, msg: &[u8]) -> Result<()> {
        if msg.is_empty() {
            return Err(self.fail(
                AlertDescription::DecodeError,
                Error::Decode("empty handshake"),
            ));
        }
        if self.state == State::Connected {
            return self.post_handshake(msg);
        }
        match msg[0] {
            HS_FINISHED => self.on_finished(msg),
            HS_CERT_VERIFY => self.on_cert_verify(msg),
            _ => {
                self.transcript.extend_from_slice(msg);
                self.dispatch_handshake(msg)
            }
        }
    }

    fn post_handshake(&mut self, msg: &[u8]) -> Result<()> {
        match msg[0] {
            HS_NEW_SESSION_TICKET => {
                self.tickets = self.tickets.saturating_add(1);
                Ok(())
            }
            HS_KEY_UPDATE => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::PeerIncompatible("KeyUpdate is not supported"),
            )),
            _ => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            )),
        }
    }

    fn dispatch_handshake(&mut self, msg: &[u8]) -> Result<()> {
        match (self.role, self.state, msg[0]) {
            (Role::Server, State::ServerWaitClientHello, HS_CLIENT_HELLO) => {
                self.server_client_hello(msg)
            }
            (Role::Client, State::ClientWaitServerHello, HS_SERVER_HELLO) => {
                self.client_server_hello(msg)
            }
            (Role::Client, State::ClientWaitEe, HS_ENCRYPTED_EXTENSIONS) => self.client_ee(msg),
            (Role::Client, State::ClientWaitCert, HS_CERTIFICATE) => self.client_certificate(msg),
            (Role::Client, State::ClientWaitCert, HS_CERT_REQUEST) => Err(self.fail(
                AlertDescription::HandshakeFailure,
                Error::PeerIncompatible("client authentication is not supported"),
            )),
            _ => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            )),
        }
    }

    fn server_client_hello(&mut self, msg: &[u8]) -> Result<()> {
        let ch = match msgs::parse_client_hello(msg) {
            Ok(ch) => ch,
            Err(err) => {
                let alert = match err {
                    Error::PeerIncompatible(_) => AlertDescription::ProtocolVersion,
                    Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
                    _ => AlertDescription::DecodeError,
                };
                return Err(self.fail(alert, err));
            }
        };
        let versions = match find_ext(&ch.extensions, EXT_SUPPORTED_VERSIONS) {
            Some(data) => match msgs::parse_versions(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => {
                return Err(self.fail(
                    AlertDescription::ProtocolVersion,
                    Error::PeerIncompatible(
                        "ClientHello has no supported_versions; TLS 1.2 is not implemented",
                    ),
                ));
            }
        };
        if !versions.contains(&TLS13) {
            return Err(self.fail(
                AlertDescription::ProtocolVersion,
                Error::PeerIncompatible("peer did not offer TLS 1.3"),
            ));
        }
        let sigs = match find_ext(&ch.extensions, EXT_SIGNATURE_ALGORITHMS) {
            Some(data) => match msgs::parse_u16_list(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => {
                return Err(self.fail(
                    AlertDescription::MissingExtension,
                    Error::PeerIncompatible("missing signature_algorithms"),
                ));
            }
        };
        let shares = match find_ext(&ch.extensions, EXT_KEY_SHARE) {
            Some(data) => match msgs::parse_key_shares(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => {
                return Err(self.fail(
                    AlertDescription::MissingExtension,
                    Error::PeerIncompatible("missing key_share"),
                ));
            }
        };
        let offered_groups = match find_ext(&ch.extensions, EXT_SUPPORTED_GROUPS) {
            Some(data) => match msgs::parse_u16_list(data) {
                Ok(v) => Some(v),
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => None,
        };
        if let Some(data) = find_ext(&ch.extensions, EXT_SERVER_NAME) {
            match msgs::parse_sni(data) {
                Ok(name) => self.sni = name,
                Err(err) => return Err(self.fail(AlertDescription::IllegalParameter, err)),
            }
        }
        if let Some(data) = find_ext(&ch.extensions, EXT_RECORD_SIZE_LIMIT) {
            if let Err(err) = self.note_record_limit(data) {
                return Err(self.fail(AlertDescription::IllegalParameter, err));
            }
        }
        let suite = match self.select_suite(&ch.cipher_suites) {
            Ok(suite) => suite,
            Err(err) => return Err(self.fail(AlertDescription::HandshakeFailure, err)),
        };
        let (group, share) = match self.select_group(&shares, offered_groups.as_deref()) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::HandshakeFailure, err)),
        };
        let (server_share, shared) = match crypto::respond(group, &share) {
            Ok(v) => v,
            Err(err) => {
                let alert = match err {
                    Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
                    _ => AlertDescription::InternalError,
                };
                return Err(self.fail(alert, err));
            }
        };
        let client_alpn = match find_ext(&ch.extensions, EXT_ALPN) {
            Some(data) => match msgs::parse_alpn(data) {
                Ok(v) => Some(v),
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => None,
        };
        let selected_alpn = if let Some(client_alpn) = client_alpn.as_ref() {
            if self.alpn_protocols.is_empty() {
                None
            } else {
                match self
                    .alpn_protocols
                    .iter()
                    .find(|p| client_alpn.iter().any(|c| c == *p))
                {
                    Some(proto) => Some(proto.clone()),
                    None => {
                        return Err(self.fail(
                            AlertDescription::NoApplicationProtocol,
                            Error::PeerIncompatible("no overlapping ALPN protocol"),
                        ));
                    }
                }
            }
        } else {
            None
        };
        let scheme = match select_scheme(self.signer.as_ref().unwrap(), &sigs) {
            Ok(s) => s,
            Err(err) => return Err(self.fail(AlertDescription::HandshakeFailure, err)),
        };

        self.suite = Some(suite);
        self.group = Some(group);
        let random = match server_random() {
            Ok(r) => r,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let sh = match msgs::build_server_hello(
            &random,
            &ch.session_id,
            suite.suite().as_u16(),
            group.as_u16(),
            &server_share,
        ) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&sh);
        self.queue_plaintext(CONTENT_HANDSHAKE, &sh);
        self.queue_ccs();
        if let Err(err) = self.install_handshake_keys(&shared) {
            return Err(self.fail(AlertDescription::InternalError, err));
        }

        let mut ee_parts = Vec::new();
        if self.sni.is_some() {
            match msgs::ext(EXT_SERVER_NAME, &[]) {
                Ok(e) => ee_parts.push(e),
                Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
            }
        }
        if let Some(proto) = &selected_alpn {
            let mut one = Vec::new();
            if let Err(err) = codec::put_vec8(&mut one, proto) {
                return Err(self.fail(AlertDescription::InternalError, err));
            }
            let mut body = Vec::new();
            if let Err(err) = codec::put_vec16(&mut body, &one) {
                return Err(self.fail(AlertDescription::InternalError, err));
            }
            match msgs::ext(EXT_ALPN, &body) {
                Ok(e) => ee_parts.push(e),
                Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
            }
        }
        let ee = match msgs::build_encrypted_extensions(&ee_parts) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&ee);
        let ders: Vec<Vec<u8>> = self.certs.iter().map(|c| c.as_ref().to_vec()).collect();
        let cert_msg = match msgs::build_certificate(&ders) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&cert_msg);
        let to_sign = cert_verify_message(suite.hash, &self.transcript, true);
        let signature = match self.signer.as_ref().unwrap().sign(scheme, &to_sign) {
            Ok(sig) => sig,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let cv = match msgs::build_cert_verify(scheme, &signature) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&cv);
        let server_hs = self.ks.as_ref().unwrap().server_hs.clone();
        let finished_hash = self.hash_transcript();
        let verify_data = match self
            .ks
            .as_ref()
            .unwrap()
            .finished_verify_data(&server_hs, &finished_hash)
        {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let finished = match msgs::build_finished(&verify_data) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&finished);
        let mut flight = Vec::new();
        flight.extend_from_slice(&ee);
        flight.extend_from_slice(&cert_msg);
        flight.extend_from_slice(&cv);
        flight.extend_from_slice(&finished);
        // The transcript hash for application secrets includes server Finished
        // and excludes client Finished. `finished` is already in `transcript`.
        let app_hash = self.hash_transcript();
        if let Err(err) = self.seal_records(CONTENT_HANDSHAKE, &flight) {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        let app = match self.ks.as_mut().unwrap().derive_application(&app_hash) {
            Ok(app) => app,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.write_key = match TrafficKey::from_secret(suite, &app.server) {
            Ok(key) => Some(key),
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.app = Some(app);
        self.alpn = selected_alpn;
        self.state = State::ServerWaitFinished;
        Ok(())
    }

    fn client_server_hello(&mut self, msg: &[u8]) -> Result<()> {
        let sh = match msgs::parse_server_hello(msg) {
            Ok(sh) => sh,
            Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
        };
        if sh.random == msgs::HRR_RANDOM {
            return Err(self.fail(
                AlertDescription::HandshakeFailure,
                Error::PeerIncompatible("HelloRetryRequest is not supported"),
            ));
        }
        if msgs::is_downgrade(&sh.random) {
            return Err(self.fail(
                AlertDescription::IllegalParameter,
                Error::PeerMisbehaved("downgrade sentinel in ServerHello"),
            ));
        }
        if sh.session_id != self.session_id {
            return Err(self.fail(
                AlertDescription::IllegalParameter,
                Error::PeerMisbehaved("legacy_session_id echo mismatch"),
            ));
        }
        for ext in &sh.extensions {
            if ext.typ != EXT_SUPPORTED_VERSIONS && ext.typ != EXT_KEY_SHARE {
                return Err(self.fail(
                    AlertDescription::IllegalParameter,
                    Error::PeerMisbehaved("illegal ServerHello extension"),
                ));
            }
        }
        let version = match find_ext(&sh.extensions, EXT_SUPPORTED_VERSIONS) {
            Some(data) if data == TLS13.to_be_bytes() => TLS13,
            Some(_) => {
                return Err(self.fail(
                    AlertDescription::ProtocolVersion,
                    Error::PeerIncompatible("ServerHello did not select TLS 1.3"),
                ));
            }
            None => {
                return Err(self.fail(
                    AlertDescription::MissingExtension,
                    Error::PeerMisbehaved("ServerHello missing supported_versions"),
                ));
            }
        };
        let _ = version;
        let suite = match self
            .cipher_suites
            .iter()
            .copied()
            .find(|s| s.suite().as_u16() == sh.cipher_suite)
        {
            Some(suite) => suite,
            None => {
                return Err(self.fail(
                    AlertDescription::IllegalParameter,
                    Error::PeerMisbehaved("ServerHello cipher suite was not offered"),
                ));
            }
        };
        let (group_id, server_share) = match find_ext(&sh.extensions, EXT_KEY_SHARE) {
            Some(data) => match msgs::parse_server_share(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => {
                return Err(self.fail(
                    AlertDescription::MissingExtension,
                    Error::PeerMisbehaved("ServerHello missing key_share"),
                ));
            }
        };
        let index = self
            .client_shares
            .iter()
            .position(|share| share.group.as_u16() == group_id);
        let Some(index) = index else {
            return Err(self.fail(
                AlertDescription::IllegalParameter,
                Error::PeerMisbehaved("server selected a group that was not offered"),
            ));
        };
        let chosen = self.client_shares.remove(index);
        self.client_shares.clear();
        let shared = match crypto::finish_share(chosen.secret, &server_share) {
            Ok(s) => s,
            Err(err) => {
                let alert = match err {
                    Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
                    _ => AlertDescription::InternalError,
                };
                return Err(self.fail(alert, err));
            }
        };
        self.suite = Some(suite);
        self.group = Some(chosen.group);
        if let Err(err) = self.install_handshake_keys(&shared) {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        self.state = State::ClientWaitEe;
        Ok(())
    }

    fn client_ee(&mut self, msg: &[u8]) -> Result<()> {
        let exts = match msgs::parse_extensions(&msg[4..]) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
        };
        if let Some(data) = find_ext(&exts, EXT_ALPN) {
            let protos = match msgs::parse_alpn(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            };
            if protos.len() != 1 || !self.alpn_protocols.iter().any(|p| p == &protos[0]) {
                return Err(self.fail(
                    AlertDescription::IllegalParameter,
                    Error::PeerMisbehaved("server selected an ALPN protocol that was not offered"),
                ));
            }
            self.alpn = Some(protos.into_iter().next().unwrap());
        }
        if let Some(data) = find_ext(&exts, EXT_RECORD_SIZE_LIMIT) {
            if let Err(err) = self.note_record_limit(data) {
                return Err(self.fail(AlertDescription::IllegalParameter, err));
            }
        }
        self.state = State::ClientWaitCert;
        Ok(())
    }

    fn client_certificate(&mut self, msg: &[u8]) -> Result<()> {
        let ders = match msgs::parse_certificate(msg) {
            Ok(v) => v,
            Err(err) => {
                let alert = if matches!(err, Error::NoCertificatesPresented) {
                    AlertDescription::CertificateUnknown
                } else {
                    AlertDescription::DecodeError
                };
                return Err(self.fail(alert, err));
            }
        };
        let certs: Vec<CertificateDer<'static>> =
            ders.into_iter().map(CertificateDer::from).collect();
        let name = self
            .server_name
            .clone()
            .ok_or_else(|| Error::General("missing server name".into()));
        let name = match name {
            Ok(name) => name,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let roots = self.roots.as_ref().unwrap().roots.clone();
        if let Err(err) = crate::verify::verify_server_chain(&certs, &roots, &name) {
            let alert = match &err {
                Error::InvalidCertificate(cert) => crate::verify::alert_for(cert),
                _ => AlertDescription::BadCertificate,
            };
            return Err(self.fail(alert, err));
        }
        self.peer_certs = Some(certs);
        self.state = State::ClientWaitCv;
        Ok(())
    }

    fn on_cert_verify(&mut self, msg: &[u8]) -> Result<()> {
        if self.role != Role::Client || self.state != State::ClientWaitCv {
            return Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            ));
        }
        let (scheme, sig) = match msgs::parse_cert_verify(msg) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
        };
        const OFFERED: [u16; 6] = [
            SIG_ECDSA_P256_SHA256,
            SIG_ECDSA_P384_SHA384,
            SIG_RSA_PSS_SHA256,
            SIG_RSA_PSS_SHA384,
            SIG_RSA_PSS_SHA512,
            SIG_ED25519,
        ];
        if !OFFERED.contains(&scheme) {
            return Err(self.fail(
                AlertDescription::IllegalParameter,
                Error::PeerIncompatible("CertificateVerify scheme was not offered"),
            ));
        }
        let suite = self.suite.unwrap();
        let signed = cert_verify_message(suite.hash, &self.transcript, true);
        let cert = &self.peer_certs.as_ref().unwrap()[0];
        if let Err(err) = crate::verify::verify_cert_signature(cert, scheme, &signed, &sig) {
            return Err(self.fail(AlertDescription::DecryptError, err));
        }
        self.transcript.extend_from_slice(msg);
        self.state = State::ClientWaitFinished;
        Ok(())
    }

    fn on_finished(&mut self, msg: &[u8]) -> Result<()> {
        let expected_state = match self.role {
            Role::Client => State::ClientWaitFinished,
            Role::Server => State::ServerWaitFinished,
        };
        if self.state != expected_state {
            return Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            ));
        }
        let vd = match msgs::parse_finished(msg) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
        };
        let suite = self.suite.unwrap();
        let transcript_hash = suite.hash.hash(&self.transcript);
        let base = match self.role {
            Role::Client => self.ks.as_ref().unwrap().server_hs.clone(),
            Role::Server => self.ks.as_ref().unwrap().client_hs.clone(),
        };
        let expect = match self
            .ks
            .as_ref()
            .unwrap()
            .finished_verify_data(&base, &transcript_hash)
        {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        if !ct_eq(vd, &expect) {
            return Err(self.fail(AlertDescription::DecryptError, Error::DecryptError));
        }
        self.transcript.extend_from_slice(msg);
        if self.role == Role::Client {
            self.client_send_finished()
        } else {
            self.server_complete()
        }
    }

    fn client_send_finished(&mut self) -> Result<()> {
        let suite = self.suite.unwrap();
        // Transcript currently includes the server Finished and not ours.
        let transcript_hash = suite.hash.hash(&self.transcript);
        let vd = match self
            .ks
            .as_ref()
            .unwrap()
            .finished_verify_data(&self.ks.as_ref().unwrap().client_hs, &transcript_hash)
        {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let fin = match msgs::build_finished(&vd) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        if let Err(err) = self.seal_records(CONTENT_HANDSHAKE, &fin) {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        self.transcript.extend_from_slice(&fin);
        let app = match self
            .ks
            .as_mut()
            .unwrap()
            .derive_application(&transcript_hash)
        {
            Ok(app) => app,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.read_key = match TrafficKey::from_secret(suite, &app.server) {
            Ok(k) => Some(k),
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.write_key = match TrafficKey::from_secret(suite, &app.client) {
            Ok(k) => Some(k),
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.app = Some(app);
        self.state = State::Connected;
        if let Err(err) = self.flush_pending() {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        Ok(())
    }

    fn server_complete(&mut self) -> Result<()> {
        let suite = self.suite.unwrap();
        let client_secret = match self.app.as_ref() {
            Some(app) => app.client.clone(),
            None => {
                return Err(self.fail(
                    AlertDescription::InternalError,
                    Error::General("missing application secrets".into()),
                ));
            }
        };
        self.read_key = match TrafficKey::from_secret(suite, &client_secret) {
            Ok(k) => Some(k),
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.state = State::Connected;
        if let Err(err) = self.flush_pending() {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        Ok(())
    }

    fn note_record_limit(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != 2 {
            return Err(Error::Decode("record_size_limit"));
        }
        let limit = u16::from_be_bytes([data[0], data[1]]);
        if limit < 64 {
            return Err(Error::PeerMisbehaved("record_size_limit below 64"));
        }
        self.peer_record_limit = Some(limit);
        Ok(())
    }

    fn select_suite(&self, offered: &[u16]) -> Result<SupportedCipherSuite> {
        let found = if self.ignore_client_order {
            self.cipher_suites
                .iter()
                .copied()
                .find(|suite| offered.contains(&suite.suite().as_u16()))
        } else {
            offered.iter().find_map(|id| {
                self.cipher_suites
                    .iter()
                    .copied()
                    .find(|suite| suite.suite().as_u16() == *id)
            })
        };
        found.ok_or(Error::PeerIncompatible("no cipher suite in common"))
    }

    fn select_group(
        &self,
        shares: &[(u16, Vec<u8>)],
        offered_groups: Option<&[u16]>,
    ) -> Result<(NamedGroup, Vec<u8>)> {
        let allowed = |group: u16| {
            offered_groups
                .map(|list| list.contains(&group))
                .unwrap_or(true)
        };
        if self.ignore_client_order {
            for group in &self.groups {
                if !allowed(group.as_u16()) {
                    continue;
                }
                if let Some((_, share)) = shares.iter().find(|(id, _)| *id == group.as_u16()) {
                    return Ok((*group, share.clone()));
                }
            }
        } else {
            for (id, share) in shares {
                if allowed(*id) && self.groups.iter().any(|group| group.as_u16() == *id) {
                    return Ok((NamedGroup(*id), share.clone()));
                }
            }
        }
        Err(Error::PeerIncompatible(
            "no compatible key share; HelloRetryRequest is not implemented",
        ))
    }

    fn flush_pending(&mut self) -> Result<()> {
        if self.pending_app.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.pending_app);
        self.seal_records(CONTENT_APP, &data)
    }

    fn write_app(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(err) = &self.failed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone()));
        }
        if self.alert_sent {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "alert already sent",
            ));
        }
        if data.is_empty() {
            return Ok(0);
        }
        if self.state != State::Connected {
            let room = self.buffer_limit.saturating_sub(self.pending_app.len());
            if room == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "handshake plaintext buffer is full",
                ));
            }
            let n = data.len().min(room);
            self.pending_app.extend_from_slice(&data[..n]);
            return Ok(n);
        }
        let cap = self.buffer_limit.max(64 * 1024);
        if self.outgoing.len() >= cap {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "TLS output buffer is full",
            ));
        }
        let mut accepted = 0;
        while accepted < data.len() && self.outgoing.len() < cap {
            let n = (data.len() - accepted).min(self.max_fragment());
            self.seal_records(CONTENT_APP, &data[accepted..accepted + n])
                .map_err(io::Error::from)?;
            accepted += n;
        }
        Ok(accepted)
    }

    fn send_close_notify(&mut self) {
        if self.alert_sent || self.failed.is_some() {
            return;
        }
        self.send_alert(AlertDescription::CloseNotify);
    }

    fn complete_io<T: Read + Write>(&mut self, io: &mut T) -> io::Result<(usize, usize)> {
        let until_handshaked = self.is_handshaking();
        let mut eof = false;
        let mut read = 0;
        let mut written = 0;
        loop {
            while self.wants_write() {
                match self.write_tls(io) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write_tls wrote zero bytes",
                        ));
                    }
                    Ok(n) => written += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        if read == 0 && written == 0 {
                            return Err(err);
                        }
                        return Ok((read, written));
                    }
                    Err(err) => return Err(err),
                }
            }
            if !until_handshaked {
                return Ok((read, written));
            }
            if !self.wants_read() {
                return Ok((read, written));
            }
            match self.read_tls(io) {
                Ok(0) => eof = true,
                Ok(n) => read += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if read == 0 && written == 0 {
                        return Err(err);
                    }
                    return Ok((read, written));
                }
                Err(err) => return Err(err),
            }
            if let Err(err) = self.process_new_packets() {
                let _ = self.write_tls(io);
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
            if until_handshaked && !self.is_handshaking() {
                while self.wants_write() {
                    match self.write_tls(io) {
                        Ok(0) => break,
                        Ok(n) => written += n,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) => return Err(err),
                    }
                }
                return Ok((read, written));
            }
            if eof {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof before the TLS handshake completed",
                ));
            }
        }
    }

    fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Connected | State::Closed)
    }

    fn wants_read(&self) -> bool {
        self.failed.is_none() && !self.peer_closed && self.plaintext.is_empty()
    }

    fn wants_write(&self) -> bool {
        !self.outgoing.is_empty()
    }

    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<()> {
        if self.is_handshaking() {
            return Err(Error::HandshakeNotComplete);
        }
        let suite = self.suite.ok_or(Error::HandshakeNotComplete)?;
        let secret = self
            .app
            .as_ref()
            .ok_or(Error::HandshakeNotComplete)?
            .exporter
            .as_slice();
        crypto::export_keying_material(suite.hash, secret, label, context, out)
    }
}

fn select_scheme(signer: &crypto::SignerKind, peer: &[u16]) -> Result<u16> {
    for scheme in peer {
        if signer.schemes().contains(scheme) {
            return Ok(*scheme);
        }
    }
    Err(Error::PeerIncompatible("no signature scheme in common"))
}

fn server_random() -> Result<[u8; 32]> {
    for _ in 0..8 {
        let mut random = [0u8; 32];
        crypto::fill_random(&mut random)?;
        if random != msgs::HRR_RANDOM && !msgs::is_downgrade(&random) {
            return Ok(random);
        }
    }
    Err(Error::FailedToGetRandom)
}

fn trace(args: std::fmt::Arguments<'_>) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("QUM_RUSTLS_TRACE").is_some()) {
        eprintln!("qum_rustls: {args}");
    }
}

/// A TLS 1.3 server connection.
pub struct ServerConnection {
    core: Core,
}

impl ServerConnection {
    pub fn new(config: Arc<ServerConfig>) -> Result<Self> {
        config.check()?;
        trace(format_args!(
            "server connection groups={} suites={}",
            config.groups.len(),
            config.cipher_suites.len()
        ));
        Ok(Self {
            core: Core {
                role: Role::Server,
                state: State::ServerWaitClientHello,
                transcript: Vec::new(),
                suite: None,
                group: None,
                ks: None,
                app: None,
                read_key: None,
                write_key: None,
                incoming: Vec::new(),
                incoming_pos: 0,
                outgoing: VecDeque::new(),
                plaintext: VecDeque::new(),
                hs_buf: Vec::new(),
                pending_app: Vec::new(),
                peer_certs: None,
                alpn: None,
                sni: None,
                peer_closed: false,
                alert_sent: false,
                failed: None,
                buffer_limit: 64 * 1024,
                max_fragment_cfg: config.max_fragment_size,
                peer_record_limit: None,
                tickets: 0,
                alpn_protocols: config.alpn_protocols.clone(),
                cipher_suites: config.cipher_suites.clone(),
                groups: config.groups.clone(),
                ignore_client_order: config.ignore_client_order,
                certs: config.certs.clone(),
                signer: Some(Arc::clone(&config.signer)),
                roots: None,
                server_name: None,
                enable_sni: false,
                client_shares: Vec::new(),
                session_id: Vec::new(),
            },
        })
    }

    pub fn server_name(&self) -> Option<&str> {
        self.core.sni.as_deref()
    }
}

/// A TLS 1.3 client connection.
pub struct ClientConnection {
    core: Core,
}

impl ClientConnection {
    pub fn new(config: Arc<ClientConfig>, name: ServerName<'static>) -> Result<Self> {
        config.check()?;
        let mut core = Core {
            role: Role::Client,
            state: State::ClientWaitServerHello,
            transcript: Vec::new(),
            suite: None,
            group: None,
            ks: None,
            app: None,
            read_key: None,
            write_key: None,
            incoming: Vec::new(),
            incoming_pos: 0,
            outgoing: VecDeque::new(),
            plaintext: VecDeque::new(),
            hs_buf: Vec::new(),
            pending_app: Vec::new(),
            peer_certs: None,
            alpn: None,
            sni: None,
            peer_closed: false,
            alert_sent: false,
            failed: None,
            buffer_limit: 64 * 1024,
            max_fragment_cfg: config.max_fragment_size,
            peer_record_limit: None,
            tickets: 0,
            alpn_protocols: config.alpn_protocols.clone(),
            cipher_suites: config.cipher_suites.clone(),
            groups: config.groups.clone(),
            ignore_client_order: false,
            certs: Vec::new(),
            signer: None,
            roots: Some(config.roots.clone()),
            server_name: Some(name),
            enable_sni: config.enable_sni,
            client_shares: Vec::new(),
            session_id: Vec::new(),
        };
        queue_client_hello(&mut core)?;
        trace(format_args!(
            "client hello queued, {} bytes",
            core.outgoing.len()
        ));
        Ok(Self { core })
    }
}

fn queue_client_hello(core: &mut Core) -> Result<()> {
    let mut random = [0u8; 32];
    crypto::fill_random(&mut random)?;
    let session_id = crypto::random_vec(32)?;
    core.session_id = session_id.clone();
    let mut shares = Vec::new();
    let mut share_entries = Vec::new();
    let mut group_entries = Vec::new();
    for group in core.groups.clone() {
        let share = crypto::offer_share(group)?;
        codec::put_u16(&mut group_entries, group.as_u16());
        codec::put_u16(&mut share_entries, group.as_u16());
        codec::put_vec16(&mut share_entries, &share.public)?;
        shares.push(share);
    }
    core.client_shares = shares;
    let mut extensions = Vec::new();
    if core.enable_sni {
        if let Some(ServerName::DnsName(dns)) = &core.server_name {
            let mut name = Vec::new();
            name.push(0);
            codec::put_vec16(&mut name, dns.as_ref().as_bytes())?;
            let mut list = Vec::new();
            codec::put_vec16(&mut list, &name)?;
            extensions.push(msgs::ext(EXT_SERVER_NAME, &list)?);
        }
    }
    let mut groups = Vec::new();
    codec::put_vec16(&mut groups, &group_entries)?;
    extensions.push(msgs::ext(EXT_SUPPORTED_GROUPS, &groups)?);
    let schemes = [
        SIG_ECDSA_P256_SHA256,
        SIG_ECDSA_P384_SHA384,
        SIG_RSA_PSS_SHA256,
        SIG_RSA_PSS_SHA384,
        SIG_RSA_PSS_SHA512,
        SIG_ED25519,
    ];
    let mut scheme_bytes = Vec::new();
    for scheme in schemes {
        codec::put_u16(&mut scheme_bytes, scheme);
    }
    let mut sigs = Vec::new();
    codec::put_vec16(&mut sigs, &scheme_bytes)?;
    extensions.push(msgs::ext(EXT_SIGNATURE_ALGORITHMS, &sigs)?);
    if !core.alpn_protocols.is_empty() {
        let mut protos = Vec::new();
        for proto in &core.alpn_protocols {
            codec::put_vec8(&mut protos, proto)?;
        }
        let mut body = Vec::new();
        codec::put_vec16(&mut body, &protos)?;
        extensions.push(msgs::ext(EXT_ALPN, &body)?);
    }
    let mut versions = vec![2];
    versions.extend_from_slice(&TLS13.to_be_bytes());
    extensions.push(msgs::ext(EXT_SUPPORTED_VERSIONS, &versions)?);
    let mut key_share = Vec::new();
    codec::put_vec16(&mut key_share, &share_entries)?;
    extensions.push(msgs::ext(EXT_KEY_SHARE, &key_share)?);
    let suites: Vec<u16> = core
        .cipher_suites
        .iter()
        .map(|suite| suite.suite().as_u16())
        .collect();
    let hello = msgs::build_client_hello(&random, &session_id, &suites, &extensions)?;
    core.transcript.extend_from_slice(&hello);
    core.queue_plaintext(CONTENT_HANDSHAKE, &hello);
    core.queue_ccs();
    core.state = State::ClientWaitServerHello;
    Ok(())
}

macro_rules! connection_impl {
    ($ty:ty) => {
        impl $ty {
            pub fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
                self.core.read_tls(rd)
            }

            pub fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
                self.core.write_tls(wr)
            }

            pub fn process_new_packets(&mut self) -> Result<IoState> {
                self.core.process_new_packets()
            }

            pub fn reader(&mut self) -> Reader<'_> {
                Reader {
                    plaintext: &mut self.core.plaintext,
                }
            }

            pub fn writer(&mut self) -> Writer<'_> {
                Writer {
                    conn: &mut self.core,
                }
            }

            pub fn wants_read(&self) -> bool {
                self.core.wants_read()
            }

            pub fn wants_write(&self) -> bool {
                self.core.wants_write()
            }

            pub fn is_handshaking(&self) -> bool {
                self.core.is_handshaking()
            }

            pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
                self.core.peer_certs.as_deref()
            }

            pub fn alpn_protocol(&self) -> Option<&[u8]> {
                self.core.alpn.as_deref()
            }

            pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
                self.core.suite
            }

            pub fn negotiated_key_exchange_group(&self) -> Option<NamedGroup> {
                self.core.group
            }

            pub fn protocol_version(&self) -> Option<ProtocolVersion> {
                self.core.suite.map(|_| ProtocolVersion::TLSv1_3)
            }

            pub fn handshake_kind(&self) -> Option<HandshakeKind> {
                self.core.suite.map(|_| HandshakeKind::Full)
            }

            pub fn send_close_notify(&mut self) {
                self.core.send_close_notify();
            }

            pub fn complete_io<T: Read + Write>(
                &mut self,
                io: &mut T,
            ) -> io::Result<(usize, usize)> {
                self.core.complete_io(io)
            }

            pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
                self.core.buffer_limit = limit.unwrap_or(usize::MAX / 4);
            }

            pub fn tls13_tickets_received(&self) -> u32 {
                self.core.tickets
            }

            pub fn export_keying_material(
                &self,
                mut output: impl AsMut<[u8]>,
                label: &[u8],
                context: Option<&[u8]>,
            ) -> Result<impl AsMut<[u8]>> {
                self.core
                    .export_keying_material(output.as_mut(), label, context)?;
                Ok(output)
            }
        }
    };
}

connection_impl!(ServerConnection);
connection_impl!(ClientConnection);

pub(crate) trait ConnIo {
    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize>;
    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize>;
    fn process_new_packets(&mut self) -> Result<IoState>;
    fn wants_read(&self) -> bool;
    fn wants_write(&self) -> bool;
    fn is_handshaking(&self) -> bool;
    fn peer_closed(&self) -> bool;
    fn plaintext_len(&self) -> usize;
    fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize>;
}

macro_rules! con_io {
    ($ty:ty) => {
        impl ConnIo for $ty {
            fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
                self.core.read_tls(rd)
            }
            fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
                self.core.write_tls(wr)
            }
            fn process_new_packets(&mut self) -> Result<IoState> {
                self.core.process_new_packets()
            }
            fn wants_read(&self) -> bool {
                self.core.wants_read()
            }
            fn wants_write(&self) -> bool {
                self.core.wants_write()
            }
            fn is_handshaking(&self) -> bool {
                self.core.is_handshaking()
            }
            fn peer_closed(&self) -> bool {
                self.core.peer_closed
            }
            fn plaintext_len(&self) -> usize {
                self.core.plaintext.len()
            }
            fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reader().read(buf)
            }
            fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.writer().write(buf)
            }
        }
    };
}

con_io!(ServerConnection);
con_io!(ClientConnection);
