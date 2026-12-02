//! Browser web gateway: serve `[[services]]` that set `web_path` to browsers.
//!
//! Custom domains arrive as opaque TLS (`TlsPassthrough`): the agent terminates
//! TLS with the ACME certificate in `acme.cert_dir/<domain>/`. Native `*.idr.to`
//! arrive as HTTP after Relay terminate (`HttpPassthrough`). Both then route:
//! a `web_host` service owns its whole domain; otherwise the longest
//! `web_path` prefix wins (stripped), and root paths an app under a prefix
//! asks for follow the Referer or the `idr_app` cookie (see `pick`).
//! `web_root` services run at `/` after a redirect, for apps that can't live
//! under a sub-path.
//!
//! `web_access = "private"` (default) needs the Target's `[web].access_key`:
//! cookie `idr_key`, `Authorization: Bearer <key>`, or a one-time `?idr_key=`
//! link that sets the cookie. `public` is open. Without any `web_path` service
//! the gateway is off and tunnels keep bridging to `[nginx]` upstreams.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result};
use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use idr_telemetry::Secret;
use parking_lot::Mutex;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::config::{Config, GatewayServiceType, WebAccess};

type Body = BoxBody<Bytes, hyper::Error>;

const KEY_PARAM: &str = "idr_key";

/// One browser route: path prefix → loopback HTTP service.
#[derive(Debug)]
struct WebRoute {
    name: String,
    /// `/` or `/name` (no trailing slash).
    prefix: String,
    /// `host:port` of the upstream (http only).
    authority: String,
    public: bool,
    inject: Vec<(HeaderName, HeaderValue)>,
    /// `web_host`: this whole domain (lowercase), every path, never stripped.
    host: Option<String>,
    /// `web_root`: opening `prefix` moves the browser to `/`; the app then
    /// owns the domain root in that browser (cookie).
    root: bool,
}

pub struct WebGateway {
    routes: Vec<WebRoute>,
    access_key: Option<Secret<String>>,
    tls: Arc<rustls::ServerConfig>,
}

impl std::fmt::Debug for WebGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebGateway")
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

impl WebGateway {
    /// `None` when no service sets `web_path` (gateway off, old behavior).
    pub fn from_config(cfg: &Config) -> Option<Arc<Self>> {
        let mut routes = Vec::new();
        for s in &cfg.services {
            if s.web_path.is_none() && s.web_host.is_none() {
                continue;
            }
            match web_route(s) {
                Ok(r) => routes.push(r),
                Err(e) => {
                    warn!(event = "target.web_route_skipped", route = %s.name, error.message = %e)
                }
            }
        }
        if routes.is_empty() {
            return None;
        }
        // Longest prefix first.
        routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        let access_key = cfg
            .web
            .access_key
            .as_ref()
            .map(|k| k.expose_str().trim())
            .filter(|k| k.len() >= 16)
            .map(|k| Secret::new(k.to_string()));
        if access_key.is_none() && routes.iter().any(|r| !r.public) {
            warn!(event = "target.web_access_key_missing");
        }
        let domains = cfg
            .acme
            .domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .collect();
        info!(event = "target.web_gateway_enabled", count = routes.len());
        Some(Arc::new(Self::new(
            routes,
            access_key,
            cfg.acme.cert_dir.clone(),
            domains,
        )))
    }

    fn new(
        routes: Vec<WebRoute>,
        access_key: Option<Secret<String>>,
        cert_dir: PathBuf,
        domains: Vec<String>,
    ) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let resolver = Arc::new(DirCertResolver {
            dir: cert_dir,
            domains,
            provider: provider.clone(),
            cache: Mutex::new(HashMap::new()),
        });
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default TLS versions")
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        // h2 first: one connection (one TLS handshake across Relay) carries
        // every asset. Browsers open WebSockets on a separate http/1.1 one.
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self {
            routes,
            access_key,
            tls: Arc::new(tls),
        }
    }

    /// Custom domain: terminate TLS here, then serve HTTP.
    pub async fn serve_tls<S>(self: Arc<Self>, io: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let tls = tokio_rustls::TlsAcceptor::from(self.tls.clone())
            .accept(io)
            .await
            .context("web TLS handshake")?;
        self.serve_http(tls).await
    }

    /// Plain HTTP (native `*.idr.to` after Relay terminate).
    pub async fn serve_http<S>(self: Arc<Self>, io: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection_with_upgrades(
                TokioIo::new(io),
                service_fn(move |req| {
                    let gw = self.clone();
                    async move { Ok::<_, Infallible>(gw.handle(req).await) }
                }),
            )
            .await
            .map_err(|e| anyhow::anyhow!("web HTTP connection: {e}"))
    }

    /// Route for a request. Returns `(route, strip_prefix)`.
    ///
    /// 1. `web_host` services own their whole domain.
    /// 2. `/name/...` goes to that path's service, prefix stripped.
    /// 3. Anything else: apps under a prefix still ask for root paths
    ///    (`/_app/x.js`, `/api`), so it goes, unstripped, to the app of the page
    ///    that asked (Referer); else to the app in the `idr_app` cookie (always
    ///    for `web_root` apps, for sub-resources otherwise: a module importing
    ///    a module has the script as Referer); else to the `/` service.
    fn pick(&self, req: &Request<Incoming>, path: &str) -> Option<(&WebRoute, bool)> {
        let host = request_host(req);
        if let Some(r) = self
            .routes
            .iter()
            .find(|r| r.host.is_some() && r.host == host)
        {
            return Some((r, false));
        }
        let on_path = || self.routes.iter().filter(|r| r.host.is_none());
        let direct = on_path().find(|r| matches_prefix(&r.prefix, path));
        if let Some(r) = direct.filter(|r| r.prefix != "/") {
            return Some((r, true));
        }
        let prefixed = |p: &str| {
            on_path().find(|r| !r.root && r.prefix != "/" && matches_prefix(&r.prefix, p))
        };
        let referer = req
            .headers()
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .and_then(|u| u.split_once("://"))
            .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
            .map(|p| p.split(['?', '#']).next().unwrap_or(p));
        if let Some(r) = referer.and_then(prefixed) {
            return Some((r, false));
        }
        // ponytail: one cookie per domain, so two apps open in two tabs share
        // it; Referer covers almost every request anyway.
        let cookie_app = cookie_value(req, APP_COOKIE)
            .and_then(|v| on_path().find(|r| r.prefix != "/" && r.prefix == v));
        if let Some(r) = cookie_app.filter(|r| r.root || !is_navigation(req)) {
            return Some((r, false));
        }
        direct.or(cookie_app).map(|r| (r, false))
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        let path = req.uri().path().to_string();
        let navigation = is_navigation(&req);
        let Some((route, strip)) = self.pick(&req, &path) else {
            return text(StatusCode::NOT_FOUND, "Not found\n");
        };
        // `web_root`: `/ollama/x?q` → `/x?q`, and this browser's root is now ollama.
        if strip && route.root {
            let rest = &path[route.prefix.len()..];
            let rest = if rest.is_empty() { "/" } else { rest };
            let q = req
                .uri()
                .query()
                .map(|q| format!("?{q}"))
                .unwrap_or_default();
            return redirect(&format!("{rest}{q}"), Some(&app_cookie(route)));
        }
        // `/ollama` → `/ollama/` so relative links resolve under the prefix.
        if strip && path == route.prefix {
            let q = req
                .uri()
                .query()
                .map(|q| format!("?{q}"))
                .unwrap_or_default();
            return redirect(&format!("{path}/{q}"), None);
        }
        if !route.public {
            match self.check_access(&req) {
                Access::Granted => {}
                Access::Link(location, cookie) => return redirect(&location, Some(&cookie)),
                Access::Denied => {
                    info!(event = "target.web_request_denied", route = %route.name, reason = "access_key");
                    return login_page();
                }
            }
        }
        match self.proxy(route, req, strip).await {
            Ok(mut r) => {
                // Remember the app of this page for its sub-resources.
                if navigation && route.host.is_none() {
                    if let Ok(v) = HeaderValue::from_str(&app_cookie(route)) {
                        r.headers_mut().append(header::SET_COOKIE, v);
                    }
                }
                r
            }
            Err(e) => {
                warn!(event = "target.web_upstream_failed", route = %route.name, error.message = %e);
                text(
                    StatusCode::BAD_GATEWAY,
                    "Service not reachable on this machine\n",
                )
            }
        }
    }

    fn check_access(&self, req: &Request<Incoming>) -> Access {
        let Some(key) = &self.access_key else {
            return Access::Denied;
        };
        let key = key.expose().as_bytes();
        if let Some(q) = req.uri().query() {
            let (given, rest): (Vec<_>, Vec<_>) =
                q.split('&').partition(|p| p.starts_with("idr_key="));
            if let Some(v) = given.first().map(|p| &p[KEY_PARAM.len() + 1..]) {
                if ct_eq(v.as_bytes(), key) {
                    let rest = rest.join("&");
                    let loc = if rest.is_empty() {
                        req.uri().path().to_string()
                    } else {
                        format!("{}?{rest}", req.uri().path())
                    };
                    let cookie = format!(
                        "{KEY_PARAM}={v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000"
                    );
                    return Access::Link(loc, cookie);
                }
            }
        }
        let bearer = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if bearer.is_some_and(|b| ct_eq(b.trim().as_bytes(), key)) {
            return Access::Granted;
        }
        let cookie_ok = req
            .headers()
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().strip_prefix("idr_key="))
            .any(|v| ct_eq(v.as_bytes(), key));
        if cookie_ok {
            Access::Granted
        } else {
            Access::Denied
        }
    }

    async fn proxy(
        &self,
        route: &WebRoute,
        mut req: Request<Incoming>,
        strip: bool,
    ) -> Result<Response<Body>> {
        // Path under the prefix, query kept.
        let path = req.uri().path();
        let rest = if !strip || route.prefix == "/" {
            path
        } else {
            &path[route.prefix.len()..]
        };
        let rest = if rest.is_empty() { "/" } else { rest };
        let pq = match req.uri().query() {
            Some(q) => format!("{rest}?{q}"),
            None => rest.to_string(),
        };
        *req.uri_mut() = Uri::try_from(pq).context("rewrite URI")?;
        // Browser may speak h2; loopback upstreams get HTTP/1.1.
        *req.version_mut() = http::Version::HTTP_11;
        let headers = req.headers_mut();
        // Apps such as Ollama only accept their own Host.
        headers.insert(header::HOST, HeaderValue::from_str(&route.authority)?);
        // Never hand our access key to the upstream.
        if let (Some(key), Some(auth)) = (&self.access_key, headers.get(header::AUTHORIZATION)) {
            if auth.as_bytes() == format!("Bearer {}", key.expose()).as_bytes() {
                headers.remove(header::AUTHORIZATION);
            }
        }
        // Nor our cookies: the access key would let any local app open the
        // other private services. Other cookies pass through.
        let kept: Vec<String> = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .map(str::trim)
            .filter(|c| {
                let name = c.split('=').next().unwrap_or(c);
                !c.is_empty() && name != KEY_PARAM && name != APP_COOKIE
            })
            .map(str::to_string)
            .collect();
        headers.remove(header::COOKIE);
        if !kept.is_empty() {
            headers.insert(header::COOKIE, HeaderValue::from_str(&kept.join("; "))?);
        }
        for (k, v) in &route.inject {
            headers.insert(k.clone(), v.clone());
        }

        // ponytail: one loopback TCP connection per request; pool if it shows up in profiles.
        let tcp = TcpStream::connect(&route.authority)
            .await
            .with_context(|| format!("connect {}", route.authority))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let client_upgrade = hyper::upgrade::on(&mut req);
        let mut resp = sender.send_request(req).await?;
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            // WebSocket and other upgrades: splice both sides.
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            tokio::spawn(async move {
                if let (Ok(a), Ok(b)) = (client_upgrade.await, upstream_upgrade.await) {
                    let _ =
                        tokio::io::copy_bidirectional(&mut TokioIo::new(a), &mut TokioIo::new(b))
                            .await;
                }
            });
        }
        debug!(event = "target.web_request_routed", route = %route.name);
        Ok(resp.map(|b| b.boxed()))
    }
}

enum Access {
    Granted,
    /// Valid `?idr_key=` link: redirect to the clean URL, set the cookie.
    Link(String, String),
    Denied,
}

fn web_route(s: &crate::config::GatewayServiceConfig) -> Result<WebRoute> {
    if s.service_type != GatewayServiceType::Http {
        anyhow::bail!("web_path needs an http service");
    }
    let host = match s.web_host.as_deref().map(|h| h.trim().to_ascii_lowercase()) {
        Some(h) if is_hostname(&h) => Some(h),
        Some(_) => anyhow::bail!("web_host must be a domain like app.example.com"),
        None => None,
    };
    let prefix = match (&host, s.web_path.as_deref()) {
        (Some(_), _) => "/".to_string(),
        (None, Some(p)) => normalize_prefix(p)?,
        (None, None) => anyhow::bail!("web_path or web_host needed"),
    };
    let base = s.base_url_parsed()?;
    let authority = base
        .strip_prefix("http://")
        // ponytail: http upstreams only; add a TLS client when a local app needs https.
        .ok_or_else(|| anyhow::anyhow!("web_path needs an http:// base_url"))?
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string();
    let mut inject = Vec::new();
    for inj in &s.inject_headers {
        let v = crate::adapters::gateway::resolve_inject_value(inj)
            .map_err(|_| anyhow::anyhow!("inject header {}: secret unavailable", inj.name))?;
        inject.push((
            HeaderName::try_from(inj.name.as_str())?,
            HeaderValue::from_str(&v)?,
        ));
    }
    Ok(WebRoute {
        name: s.name.clone(),
        root: host.is_none() && prefix != "/" && s.web_root,
        prefix,
        authority,
        public: s.web_access == WebAccess::Public,
        inject,
        host,
    })
}

/// `"ollama"`, `"/ollama/"` → `"/ollama"`; `""`, `"/"` → `"/"`.
fn normalize_prefix(p: &str) -> Result<String> {
    let t = p.trim().trim_matches('/');
    if t.is_empty() {
        return Ok("/".into());
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
        || t.split('/').any(|s| s.is_empty() || s == "." || s == "..")
    {
        anyhow::bail!("web_path must be like /name");
    }
    Ok(format!("/{t}"))
}

fn matches_prefix(prefix: &str, path: &str) -> bool {
    prefix == "/"
        || path == prefix
        || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// `Host` (h1) or `:authority` (h2), lowercase, without port.
fn request_host(req: &Request<Incoming>) -> Option<String> {
    let h = req.uri().host().or_else(|| {
        req.headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
    })?;
    let h = h.rsplit_once(':').map_or(h, |(name, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            name
        } else {
            h
        }
    });
    Some(h.to_ascii_lowercase())
}

fn is_hostname(h: &str) -> bool {
    h.contains('.')
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn app_cookie(route: &WebRoute) -> String {
    format!(
        "{APP_COOKIE}={}; Path=/; Secure; SameSite=Lax",
        route.prefix
    )
}

/// Cookie naming the prefixed app last served (`/ollama`), for requests with no Referer.
const APP_COOKIE: &str = "idr_app";

/// Page load (not a script/style/fetch). No `Sec-Fetch-Dest` (curl, old
/// browsers) counts as a page, so the path's own route wins.
fn is_navigation(req: &Request<Incoming>) -> bool {
    req.headers()
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .map_or(true, |d| matches!(d, "document" | "iframe" | "frame"))
}

fn cookie_value<'a>(req: &'a Request<Incoming>, name: &str) -> Option<&'a str> {
    req.headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn full(s: impl Into<Bytes>) -> Body {
    Full::new(s.into()).map_err(|never| match never {}).boxed()
}

fn text(status: StatusCode, body: &'static str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full(body))
        .expect("static response")
}

fn redirect(location: &str, cookie: Option<&str>) -> Response<Body> {
    let mut b = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(c) = cookie {
        b = b.header(header::SET_COOKIE, c);
    }
    b.body(full(""))
        .unwrap_or_else(|_| text(StatusCode::BAD_REQUEST, "Bad request\n"))
}

fn login_page() -> Response<Body> {
    const PAGE: &str = "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
<title>Private service</title><body style=\"font:16px system-ui;max-width:28rem;margin:15vh auto;padding:0 16px\">\
<h1 style=\"font-size:1.3rem\">This service is private</h1>\
<p>Enter the access key from the IDR Target app.</p>\
<form method=get><input name=idr_key type=password autofocus required style=\"width:100%;padding:.5rem;font:inherit\">\
<button style=\"margin-top:.75rem;padding:.5rem 1rem;font:inherit\">Open</button></form></body>";
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full(PAGE))
        .expect("static response")
}

/// Loads `dir/<sni>/{fullchain,privkey}.pem` for configured custom domains,
/// reloading when ACME renews the files.
#[derive(Debug)]
struct DirCertResolver {
    dir: PathBuf,
    domains: Vec<String>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    cache: Mutex<HashMap<String, (SystemTime, Arc<CertifiedKey>)>>,
}

impl DirCertResolver {
    fn load(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        let dir = self.dir.join(domain);
        let (cert_path, key_path) = (dir.join("fullchain.pem"), dir.join("privkey.pem"));
        let mtime = std::fs::metadata(&cert_path)
            .and_then(|m| m.modified())
            .ok()?;
        if let Some((t, ck)) = self.cache.lock().get(domain) {
            if *t == mtime {
                return Some(ck.clone());
            }
        }
        let certs = rustls_pemfile::certs(&mut std::fs::read(&cert_path).ok()?.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let key =
            rustls_pemfile::private_key(&mut std::fs::read(&key_path).ok()?.as_slice()).ok()??;
        let signer = self.provider.key_provider.load_private_key(key).ok()?;
        let ck = Arc::new(CertifiedKey::new(certs, signer));
        self.cache
            .lock()
            .insert(domain.to_string(), (mtime, ck.clone()));
        Some(ck)
    }
}

impl ResolvesServerCert for DirCertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // Only configured domains: the SNI never becomes an arbitrary path.
        let sni = hello.server_name()?.to_ascii_lowercase();
        if !self.domains.contains(&sni) {
            return None;
        }
        self.load(&sni)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_normalize_and_match() {
        assert_eq!(normalize_prefix("").unwrap(), "/");
        assert_eq!(normalize_prefix("/").unwrap(), "/");
        assert_eq!(normalize_prefix("ollama/").unwrap(), "/ollama");
        assert!(normalize_prefix("/../x").is_err());
        assert!(normalize_prefix("/a b").is_err());
        assert!(matches_prefix("/", "/anything"));
        assert!(matches_prefix("/ollama", "/ollama"));
        assert!(matches_prefix("/ollama", "/ollama/api/tags"));
        assert!(!matches_prefix("/ollama", "/ollamax"));
    }

    /// Upstream that echoes `<Host> <path>`; gateway served over an in-memory pipe.
    #[tokio::test]
    async fn routes_private_and_public_services() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = up.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = up.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split(' ').nth(1).unwrap_or("").to_string();
                    let host = req
                        .lines()
                        .find_map(|l| l.strip_prefix("host: ").or(l.strip_prefix("Host: ")))
                        .unwrap_or("")
                        .to_string();
                    // `auth=true`: an IDR credential reached the upstream (a leak).
                    let lower = req.to_ascii_lowercase();
                    let auth = lower.contains("authorization:") || lower.contains("idr_key");
                    let kept = lower.contains("keep=1");
                    let body = format!("{host} {path} auth={auth}{}", if kept { " x" } else { "" });
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        let route = |name: &str, prefix: &str, public| WebRoute {
            name: name.into(),
            prefix: prefix.into(),
            authority: authority.clone(),
            public,
            inject: vec![],
            host: None,
            root: false,
        };
        let key = "k".repeat(32);
        let gw = Arc::new(WebGateway::new(
            vec![route("ollama", "/ollama", false), route("site", "/", true)],
            Some(Secret::new(key.clone())),
            PathBuf::new(),
            vec![],
        ));

        let get = |path: String, extra: Vec<(&'static str, String)>| {
            let gw = gw.clone();
            async move {
                let (client, server) = tokio::io::duplex(64 * 1024);
                tokio::spawn(gw.serve_http(server));
                let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                    .await
                    .unwrap();
                tokio::spawn(conn);
                let mut b = Request::get(path).header("host", "go.example.com");
                for (k, v) in extra {
                    b = b.header(k, v);
                }
                let resp = tx
                    .send_request(b.body(Full::new(Bytes::new())).unwrap())
                    .await
                    .unwrap();
                let status = resp.status();
                let cookie = resp
                    .headers()
                    .get(header::SET_COOKIE)
                    .map(|v| v.to_str().unwrap().to_string());
                let loc = resp
                    .headers()
                    .get(header::LOCATION)
                    .map(|v| v.to_str().unwrap().to_string());
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                (
                    status,
                    String::from_utf8_lossy(&body).to_string(),
                    cookie,
                    loc,
                )
            }
        };

        // Public site: open, Host rewritten, path kept.
        let (s, body, ..) = get("/index.html".into(), vec![]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, format!("{authority} /index.html auth=false"));

        // Private without key: login page.
        let (s, ..) = get("/ollama/api/tags".into(), vec![]).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, ..) = get(
            "/ollama/api/tags".into(),
            vec![("authorization", "Bearer nope".into())],
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // Bearer key: prefix stripped, key not forwarded.
        let (s, body, ..) = get(
            "/ollama/api/tags".into(),
            vec![("authorization", format!("Bearer {key}"))],
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, format!("{authority} /api/tags auth=false"));

        // One-time link: cookie set, redirected to the clean URL; cookie then works.
        let (s, _, cookie, loc) = get(format!("/ollama/?a=1&idr_key={key}"), vec![]).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        assert_eq!(loc.as_deref(), Some("/ollama/?a=1"));
        let cookie = cookie.unwrap();
        assert!(cookie.contains("HttpOnly") && cookie.contains("Secure"));
        let (s, body, ..) = get(
            "/ollama/?a=1".into(),
            vec![("cookie", format!("keep=1; idr_key={key}"))],
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        // Access key stripped before the upstream; other cookies (keep=1) kept.
        assert_eq!(body, format!("{authority} /?a=1 auth=false x"));

        // Root asset asked by a page under /ollama goes to that app, unstripped
        // (private, so 401 without the key; the public "/" site would say 200).
        let from_ollama = (
            "referer",
            "https://go.example.com/ollama/chat?x=1".to_string(),
        );
        let (s, ..) = get("/_app/start.js".into(), vec![from_ollama.clone()]).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, body, ..) = get(
            "/_app/start.js".into(),
            vec![from_ollama, ("cookie", format!("idr_key={key}"))],
        )
        .await;
        assert_eq!(
            (s, body),
            (
                StatusCode::OK,
                format!("{authority} /_app/start.js auth=false")
            )
        );
        // Page loads remember their app for sub-resources.
        let (_, _, cookie, _) = get(
            "/ollama/".into(),
            vec![("authorization", format!("Bearer {key}"))],
        )
        .await;
        assert_eq!(
            cookie.as_deref(),
            Some("idr_app=/ollama; Path=/; Secure; SameSite=Lax")
        );
        let (_, _, cookie, _) = get("/".into(), vec![]).await;
        assert_eq!(
            cookie.as_deref(),
            Some("idr_app=/; Path=/; Secure; SameSite=Lax")
        );
        // Module imported by a module (Referer is the script): cookie decides;
        // a page load at the same path still gets the "/" site.
        let app = ("cookie", "idr_app=/ollama".to_string());
        let script = ("sec-fetch-dest", "script".to_string());
        let (s, ..) = get("/src/dep.js".into(), vec![app.clone(), script]).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let doc = ("sec-fetch-dest", "document".to_string());
        let (s, ..) = get("/src/dep.js".into(), vec![app, doc]).await;
        assert_eq!(s, StatusCode::OK);

        // Bare prefix redirects to the slash form.
        let (s, _, _, loc) = get("/ollama".into(), vec![]).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        assert_eq!(loc.as_deref(), Some("/ollama/"));
    }

    /// Upstream answering `<name> <path>`.
    async fn named_upstream(name: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = up.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = up.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = format!("{name} {}", req.split(' ').nth(1).unwrap_or(""));
                    let resp = format!(
                        "HTTP/1.1 200 OK
Content-Length: {}
Connection: close

{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        authority
    }

    /// `(status, body, set-cookie, location)` for one GET.
    async fn get_on(
        gw: &Arc<WebGateway>,
        host: &str,
        path: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, String, Option<String>, Option<String>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(gw.clone().serve_http(server));
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        tokio::spawn(conn);
        let mut b = Request::get(path).header("host", host);
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        let resp = tx
            .send_request(b.body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap();
        let h = |n| {
            resp.headers()
                .get(n)
                .map(|v: &HeaderValue| v.to_str().unwrap().to_string())
        };
        let (cookie, loc) = (h(header::SET_COOKIE), h(header::LOCATION));
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into(), cookie, loc)
    }

    /// Whole-domain services and "open at root" path services.
    #[tokio::test]
    async fn host_and_root_modes() {
        let route =
            |name: &str, authority: String, prefix: &str, host: Option<&str>, root| WebRoute {
                name: name.into(),
                prefix: prefix.into(),
                authority,
                public: true,
                inject: vec![],
                host: host.map(Into::into),
                root,
            };
        let (chat, portal, site) = (
            named_upstream("chat").await,
            named_upstream("portal").await,
            named_upstream("site").await,
        );
        let gw = Arc::new(WebGateway::new(
            vec![
                route("chat", chat.clone(), "/", Some("chat.example.com"), false),
                route("chat-path", chat, "/ollama", None, true),
                route("portal", portal, "/portal", None, false),
                route("site", site, "/", None, false),
            ],
            None,
            PathBuf::new(),
            vec![],
        ));
        let go = "go.example.com";

        // Own domain: every path, unstripped, even ones other services use.
        let (_, body, cookie, _) = get_on(&gw, "Chat.Example.com:443", "/portal/x", &[]).await;
        assert_eq!((body.as_str(), cookie), ("chat /portal/x", None));

        // Open at root: /ollama/c/1?q moves to /c/1?q and remembers the app.
        let (s, _, cookie, loc) = get_on(&gw, go, "/ollama/c/1?q=2", &[]).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        assert_eq!(loc.as_deref(), Some("/c/1?q=2"));
        assert_eq!(
            cookie.as_deref(),
            Some("idr_app=/ollama; Path=/; Secure; SameSite=Lax")
        );
        let (_, _, _, loc) = get_on(&gw, go, "/ollama", &[]).await;
        assert_eq!(loc.as_deref(), Some("/"));
        // Then root pages *and* assets go to it, over the "/" site.
        let jar = ("cookie", "idr_app=/ollama");
        let doc = ("sec-fetch-dest", "document");
        let (_, body, ..) = get_on(&gw, go, "/c/1", &[jar, doc]).await;
        assert_eq!(body, "chat /c/1");
        let (_, body, ..) = get_on(&gw, go, "/_app/x.js", &[jar]).await;
        assert_eq!(body, "chat /_app/x.js");
        // Other prefixes still win; without the cookie "/" is the site.
        let (_, body, ..) = get_on(&gw, go, "/portal/a", &[jar]).await;
        assert_eq!(body, "portal /a");
        let (_, body, ..) = get_on(&gw, go, "/c/1", &[doc]).await;
        assert_eq!(body, "site /c/1");
    }

    /// Custom-domain path: cert loaded from `cert_dir/<sni>/`, unknown SNI refused.
    #[tokio::test]
    async fn terminates_tls_with_the_domain_certificate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["go.example.com".into()]).unwrap();
        let dom = dir.path().join("go.example.com");
        std::fs::create_dir_all(&dom).unwrap();
        std::fs::write(dom.join("fullchain.pem"), cert.cert.pem()).unwrap();
        std::fs::write(dom.join("privkey.pem"), cert.key_pair.serialize_pem()).unwrap();

        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = up.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut s, _) = up.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });
        let gw = Arc::new(WebGateway::new(
            vec![WebRoute {
                name: "site".into(),
                prefix: "/".into(),
                authority,
                public: true,
                inject: vec![],
                host: None,
                root: false,
            }],
            None,
            dir.path().to_path_buf(),
            vec!["go.example.com".into()],
        ));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let connect = |sni: &'static str| {
            let gw = gw.clone();
            let client_cfg = client_cfg.clone();
            async move {
                let (client, server) = tokio::io::duplex(64 * 1024);
                tokio::spawn(gw.serve_tls(server));
                let name = rustls::pki_types::ServerName::try_from(sni).unwrap();
                tokio_rustls::TlsConnector::from(client_cfg)
                    .connect(name, client)
                    .await
            }
        };

        assert!(connect("other.example.com").await.is_err());
        let mut tls = connect("go.example.com").await.unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: go.example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out).await;
        let out = String::from_utf8_lossy(&out);
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(out.ends_with("ok"), "{out}");
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
