use crate::url::UrlExt;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;
use url::Url;
use wreq::{redirect::Policy, CertStore, Client, Identity, Proxy};
use wreq_util::Emulation;

/// Browser profile whose TLS/JA3/JA4 and HTTP/2 fingerprints are emulated on every
/// request. Kept in sync with a recent desktop Chrome; the matching User-Agent and
/// header order are supplied by the emulation itself.
const EMULATION: Emulation = Emulation::Chrome137;

/// Configuration struct for initializing a reqwest client
pub struct ClientConfig<'a, I>
where
    I: IntoIterator,
    I::Item: AsRef<Path> + std::fmt::Debug,
{
    /// The timeout for requests in seconds
    pub timeout: u64,
    /// The User-Agent string to use for requests
    pub user_agent: &'a str,
    /// Whether to follow redirects
    pub redirects: bool,
    /// Whether to allow insecure connections
    pub insecure: bool,
    /// Headers to include in requests.
    ///
    /// Not consumed when building the client: applying them as wreq default_headers would
    /// replace (wipe) the browser-emulation header set. They are instead applied per
    /// request in `make_request`, where wreq merges them over the emulated defaults.
    /// Kept here so the construction sites and public API stay unchanged.
    #[allow(dead_code)]
    pub headers: &'a HashMap<String, String>,
    /// Proxy server to use for requests
    pub proxy: Option<&'a str>,
    /// Server certificates to use for requests
    pub server_certs: Option<I>,
    /// Client certificate to use for requests
    pub client_cert: Option<&'a str>,
    /// Client key to use for requests
    pub client_key: Option<&'a str>,
    /// scope for redirect handling
    pub scope: &'a [Url],
}

/// Create a redirect policy based on the provided config
fn create_redirect_policy<I>(config: &ClientConfig<'_, I>) -> Policy
where
    I: IntoIterator,
    I::Item: AsRef<Path> + std::fmt::Debug,
{
    // old behavior set Policy::limited(10) if redirects were enabled
    // and Policy::none() if they were not. New policy behavior is
    // scope-aware when redirects are enabled and scope is provided.

    if config.redirects && config.scope.is_empty() {
        // scope should never be empty, so this should never be hit, just a fallback
        Policy::limited(10)
    } else if config.redirects {
        // create a custom policy that checks scope for each redirect
        let scoped_urls = config.scope.to_vec();

        Policy::custom(move |attempt| {
            let redirect_url = attempt.url();

            if redirect_url.is_in_scope(&scoped_urls) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        })
    } else {
        Policy::none()
    }
}

/// Create and return an instance of [wreq::Client](https://docs.rs/reqwest/latest/reqwest/struct.Client.html)
/// with optional scope-aware redirect handling
pub fn initialize<I>(config: ClientConfig<'_, I>) -> Result<Client>
where
    I: IntoIterator,
    I::Item: AsRef<Path> + std::fmt::Debug,
{
    let policy = create_redirect_policy(&config);

    let mut client = Client::builder()
        // emulate a real browser's TLS/JA3/JA4 + HTTP/2 fingerprint. This is what lets
        // requests blend in with normal traffic; a matching User-Agent alone is checked
        // *after* the TLS handshake and does not change the fingerprint.
        //
        // NOTE: .emulation() installs the browser's full default header set (sec-ch-ua,
        // sec-fetch-*, accept, accept-encoding, user-agent, ...) and their order. We must
        // NOT call .default_headers() afterwards: in wreq that *replaces* the header map
        // (std::mem::swap), which would wipe the emulated headers and leave a Chrome JA3
        // paired with non-browser headers -- an instant giveaway to WAFs. The user's own
        // -H headers are applied per-request in make_request(), where wreq merges them on
        // top of these defaults without overwriting them.
        .emulation(EMULATION)
        .timeout(Duration::new(config.timeout, 0))
        // wreq verifies certificates by default; invert the flag for --insecure
        .cert_verification(!config.insecure)
        .redirect(policy);

    // Let the emulation set the User-Agent (it matches the emulated fingerprint). Only
    // override it when the user explicitly asked for a custom one -- the built-in default
    // of "feroxbuster/x.y.z" would contradict the fingerprint and unmask the scanner.
    if !config.user_agent.starts_with("feroxbuster/") {
        client = client.user_agent(config.user_agent);
    }

    if let Some(some_proxy) = config.proxy {
        if !some_proxy.is_empty() {
            // it's not an empty string; set the proxy
            let proxy_obj = Proxy::all(some_proxy)?;
            // just add the proxy to the client
            // don't build and return it just yet
            client = client.proxy(proxy_obj);
        }
    }

    // Custom root CAs (--server-certs) and a client certificate (--client-cert/-key) both
    // live in wreq's CertStore, so collect them and build a single store when needed.
    let server_certs: Vec<Vec<u8>> = match config.server_certs {
        Some(certs) => {
            let mut buffers = Vec::new();
            for cert_path in certs.into_iter() {
                buffers.push(std::fs::read(&cert_path)?);
            }
            buffers
        }
        None => Vec::new(),
    };

    let identity = match (config.client_cert, config.client_key) {
        (Some(cert_path), Some(key_path)) if !cert_path.is_empty() && !key_path.is_empty() => {
            let cert = std::fs::read(cert_path)?;
            let key = std::fs::read(key_path)?;

            Some(Identity::from_pkcs8_pem(&cert, &key).with_context(|| {
                format!(
                    "either {cert_path} or {key_path} are invalid; expecting PEM encoded certificate and key")
            })?)
        }
        _ => None,
    };

    if !server_certs.is_empty() || identity.is_some() {
        // start from the default system roots so public CAs keep working, then add extras
        let mut store = CertStore::builder().set_default_paths();

        for buf in &server_certs {
            // PEM certificates begin with the "-----BEGIN" armor; treat anything else as DER
            if buf.starts_with(b"-----BEGIN") {
                store = store.add_pem_cert(buf.as_slice());
            } else {
                store = store.add_der_cert(buf.as_slice());
            }
        }

        if let Some(identity) = identity {
            store = store.identity(identity);
        }

        let store = store
            .build()
            .context("the provided certificate(s)/key could not be loaded into the TLS store")?;

        client = client.cert_store(store);
    }

    Ok(client.build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic]
    /// create client with a bad proxy, expect panic
    fn client_with_bad_proxy() {
        let headers = HashMap::new();
        let client_config = ClientConfig {
            timeout: 0,
            user_agent: "stuff",
            redirects: true,
            insecure: false,
            headers: &headers,
            proxy: Some("not a valid proxy"),
            server_certs: Option::<Vec<String>>::None,
            client_cert: None,
            client_key: None,
            scope: &Vec::new(),
        };
        initialize(client_config).unwrap();
    }

    #[test]
    /// create client with a proxy, expect no error
    fn client_with_good_proxy() {
        let headers = HashMap::new();
        let proxy = "http://127.0.0.1:8080";
        let client_config = ClientConfig {
            timeout: 0,
            user_agent: "stuff",
            redirects: true,
            insecure: true,
            headers: &headers,
            proxy: Some(proxy),
            server_certs: Option::<Vec<String>>::None,
            client_cert: None,
            client_key: None,
            scope: &Vec::new(),
        };
        initialize(client_config).unwrap();
    }

    #[test]
    /// create client with a server cert in pem format, expect no error
    fn client_with_valid_server_pem() {
        let headers = HashMap::new();
        let server_certs = vec!["tests/mutual-auth/certs/server/server.crt.1".to_string()];
        let client_config = ClientConfig {
            timeout: 0,
            user_agent: "stuff",
            redirects: true,
            insecure: true,
            headers: &headers,
            proxy: None,
            server_certs: Some(server_certs),
            client_cert: None,
            client_key: None,
            scope: &Vec::new(),
        };
        initialize(client_config).unwrap();
    }

    #[test]
    /// create client with a server cert in der format, expect no error
    fn client_with_valid_server_der() {
        let headers = HashMap::new();
        let server_certs = vec!["tests/mutual-auth/certs/server/server.der".to_string()];
        let client_config = ClientConfig {
            timeout: 0,
            user_agent: "stuff",
            redirects: true,
            insecure: true,
            headers: &headers,
            proxy: None,
            server_certs: Some(server_certs),
            client_cert: None,
            client_key: None,
            scope: &Vec::new(),
        };
        initialize(client_config).unwrap();
    }

    #[test]
    /// create client with two server certs (pem and der), expect no error
    fn client_with_valid_server_pem_and_der() {
        let headers = HashMap::new();
        let server_certs = vec![
            "tests/mutual-auth/certs/server/server.crt.1".to_string(),
            "tests/mutual-auth/certs/server/server.der".to_string(),
        ];

        println!("{}", std::env::current_dir().unwrap().display());

        let client_config = ClientConfig {
            timeout: 0,
            user_agent: "stuff",
            redirects: true,
            insecure: true,
            headers: &headers,
            proxy: None,
            server_certs: Some(server_certs),
            client_cert: None,
            client_key: None,
            scope: &Vec::new(),
        };
        initialize(client_config).unwrap();
    }

    /// create client with invalid certificate, expect panic
    #[test]
    #[should_panic]
    fn client_with_invalid_server_cert() {
        let headers = HashMap::new();
        let server_certs = vec!["tests/mutual-auth/certs/client/client.key".to_string()];
        let client_config = ClientConfig {
            timeout: 0,
            user_agent: "stuff",
            redirects: true,
            insecure: true,
            headers: &headers,
            proxy: None,
            server_certs: Some(server_certs),
            client_cert: None,
            client_key: None,
            scope: &Vec::new(),
        };
        initialize(client_config).unwrap();
    }

    #[test]
    /// test that scope-aware client can be created with valid parameters
    fn initialize_with_scope_creates_client() {
        let headers = HashMap::new();
        let scope = vec![
            Url::parse("https://api.example.com").unwrap(),
            Url::parse("https://cdn.example.com").unwrap(),
        ];

        let client_config = ClientConfig {
            timeout: 5,
            user_agent: "test-agent",
            redirects: true,
            insecure: false,
            headers: &headers,
            proxy: None,
            server_certs: Option::<Vec<String>>::None,
            client_cert: None,
            client_key: None,
            scope: &scope,
        };
        let client = initialize(client_config);

        assert!(client.is_ok());
    }

    #[test]
    /// test that scope-aware client works without scope (should use default behavior)
    fn initialize_with_scope_empty_scope() {
        let headers = HashMap::new();
        let scope = vec![];

        let client_config = ClientConfig {
            timeout: 5,
            user_agent: "test-agent",
            redirects: true,
            insecure: false,
            headers: &headers,
            proxy: None,
            server_certs: Option::<Vec<String>>::None,
            client_cert: None,
            client_key: None,
            scope: &scope,
        };
        let client = initialize(client_config);

        assert!(client.is_ok());
    }
}
