use std::net::IpAddr;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use crate::error::{ProxyError, Result};
use crate::{AsyncStream, BoxedStream};

#[allow(deprecated)]
pub(crate) async fn wrap_tls<S>(server: &str, stream: S, sni: Option<&str>) -> Result<BoxedStream>
where
    S: AsyncStream + 'static,
{
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| ProxyError::Protocol(format!("failed to build TLS config: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let name = sni.unwrap_or(server);
    let server_name = match name.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(name.to_string()).map_err(|error| {
            ProxyError::Protocol(format!("invalid TLS server name `{name}`: {error}"))
        })?,
    };

    let stream = TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
        .map_err(|error| {
            ProxyError::Connect(format!("TLS handshake with {name} failed: {error}"))
        })?;
    Ok(Box::new(stream))
}
