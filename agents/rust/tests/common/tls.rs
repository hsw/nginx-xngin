//! TLS for `Server::listen` tests: a throwaway CA, a server cert for
//! `localhost` signed by it, the listener's config and a client that
//! trusts the CA.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use xngin_rs::tls;

/// The listener's config (`Server::tls`) and a client config that
/// trusts it. `name` keeps the temp PEM files of parallel tests apart.
pub fn pair(name: &str) -> (Arc<tls::rustls::ServerConfig>, Arc<ClientConfig>) {
    let mut ca_params = rcgen::CertificateParams::new(vec!["test-ca".into()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let srv_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let dir = std::env::temp_dir().join(format!("xngin-tls-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let crt = dir.join("srv.pem");
    let key = dir.join("srv.key");
    std::fs::write(&crt, srv.pem()).unwrap();
    std::fs::write(&key, srv_key.serialize_pem()).unwrap();
    let srv_cfg = tls::server_config(&crt, &key, None).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    tls::ensure_aws_lc();
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let cli_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (srv_cfg, Arc::new(cli_cfg))
}

/// The client side of a TLS handshake over `io`, for `localhost`.
pub async fn connect<S>(cfg: Arc<ClientConfig>, io: S) -> TlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    TlsConnector::from(cfg)
        .connect(ServerName::try_from("localhost").unwrap(), io)
        .await
        .expect("TLS handshake")
}
