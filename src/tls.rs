//! The one TLS provider of the program. Everything that speaks TLS (web
//! interface, LDAP, update check, notifications) uses *ring*.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// rustls deprecates its *ring* provider because it has no post-quantum key
/// exchange. Its replacement, `aws-lc-rs`, would add a second C library and a
/// new build requirement; that is a decision of its own.
#[expect(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS settings for outgoing HTTPS requests. `ureq` is built without a
/// provider of its own, so every agent needs these.
pub(crate) fn client() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(provider())
        .build()
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    /// Without a provider `ureq` panics when it starts the handshake.
    #[test]
    fn https_agents_have_a_provider() {
        for agent in [crate::update::agent(), crate::notify::agent()] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || drop(listener.accept()));
            assert!(
                agent
                    .get(format!("https://127.0.0.1:{port}/"))
                    .call()
                    .is_err()
            );
            server.join().unwrap();
        }
    }
}
