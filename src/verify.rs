use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use webpki::{self, EndEntityCert};

use crate::crypto::SignerKind;
use crate::error::{CertificateError, Error, Result};
use crate::msgs::{
    SIG_ECDSA_P256_SHA256, SIG_ECDSA_P384_SHA384, SIG_ED25519, SIG_RSA_PSS_SHA256,
    SIG_RSA_PSS_SHA384, SIG_RSA_PSS_SHA512,
};

fn alg(scheme: u16) -> Option<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm> {
    match scheme {
        SIG_ECDSA_P256_SHA256 => Some(webpki::ring::ECDSA_P256_SHA256),
        SIG_ECDSA_P384_SHA384 => Some(webpki::ring::ECDSA_P384_SHA384),
        SIG_RSA_PSS_SHA256 => Some(webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY),
        SIG_RSA_PSS_SHA384 => Some(webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY),
        SIG_RSA_PSS_SHA512 => Some(webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY),
        SIG_ED25519 => Some(webpki::ring::ED25519),
        _ => None,
    }
}

pub(crate) fn map_webpki(err: webpki::Error) -> CertificateError {
    match err {
        webpki::Error::CertExpired { .. } => CertificateError::Expired,
        webpki::Error::CertNotValidYet { .. } => CertificateError::NotValidYet,
        webpki::Error::UnknownIssuer => CertificateError::UnknownIssuer,
        webpki::Error::CertNotValidForName(_) => CertificateError::NotValidForName,
        webpki::Error::InvalidSignatureForPublicKey => CertificateError::BadSignature,
        webpki::Error::BadDer | webpki::Error::BadDerTime | webpki::Error::TrailingData(_) => {
            CertificateError::BadEncoding
        }
        other => CertificateError::Other(other.to_string()),
    }
}

pub(crate) fn alert_for(err: &CertificateError) -> crate::msgs::AlertDescription {
    use crate::msgs::AlertDescription::*;
    match err {
        CertificateError::Expired | CertificateError::NotValidYet => CertificateExpired,
        CertificateError::UnknownIssuer => UnknownCa,
        CertificateError::NotValidForName => CertificateUnknown,
        CertificateError::BadSignature => DecryptError,
        CertificateError::BadEncoding | CertificateError::Other(_) => BadCertificate,
    }
}

pub(crate) fn verify_server_chain(
    certs: &[CertificateDer<'static>],
    roots: &[TrustAnchor<'static>],
    name: &ServerName<'_>,
) -> Result<()> {
    if certs.is_empty() {
        return Err(Error::NoCertificatesPresented);
    }
    if roots.is_empty() {
        return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
    }
    let ee = EndEntityCert::try_from(&certs[0])
        .map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    let now = UnixTime::now();
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        roots,
        &certs[1..],
        now,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    ee.verify_is_valid_for_subject_name(name)
        .map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    Ok(())
}

pub(crate) fn verify_cert_signature(
    cert: &CertificateDer<'static>,
    scheme: u16,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let alg = alg(scheme).ok_or(Error::PeerIncompatible("unsupported signature scheme"))?;
    let ee =
        EndEntityCert::try_from(cert).map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    ee.verify_signature(alg, message, signature)
        .map_err(|err| Error::InvalidCertificate(map_webpki(err)))
}

pub(crate) fn signer_matches_cert(
    signer: &SignerKind,
    cert: &CertificateDer<'static>,
) -> Result<()> {
    let scheme = signer.schemes()[0];
    let message = b"qum_rustls certificate key consistency check";
    let signature = signer.sign(scheme, message)?;
    verify_cert_signature(cert, scheme, message, &signature)
        .map_err(|_| Error::General("private key does not match the end-entity certificate".into()))
}

pub(crate) fn anchor_from_der(der: &CertificateDer<'_>) -> Result<TrustAnchor<'static>> {
    let anchor = webpki::anchor_from_trusted_cert(der)
        .map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    Ok(anchor.to_owned())
}
