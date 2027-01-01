use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::http::header::AUTHORIZATION;
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Connector, Message, WebSocket, client_tls_with_config};
use wfg_proto::parse::{validate_gateway_url, validate_machine_key};
use wfg_proto::{GatewayClientFrame, GatewayServerFrame};
use zeroize::Zeroizing;

pub const MAX_WS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamError {
    Disconnected(String),
    AuthFailed(String),
    Protocol(String),
    Unavailable(String),
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disconnected(s) => write!(f, "upstream disconnected: {s}"),
            Self::AuthFailed(s) => write!(f, "authentication failed: {s}"),
            Self::Protocol(s) => write!(f, "protocol error: {s}"),
            Self::Unavailable(s) => write!(f, "upstream unavailable: {s}"),
        }
    }
}

impl std::error::Error for UpstreamError {}

pub trait UpstreamConnection: Send {
    fn send_frame(&mut self, frame: &GatewayClientFrame) -> Result<(), UpstreamError>;
    fn recv_frame(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<GatewayServerFrame>, UpstreamError>;
    fn close(&mut self);
}

pub trait UpstreamConnector: Send + Sync {
    fn connect(&self) -> Result<Box<dyn UpstreamConnection>, UpstreamError>;

    fn connect_with_timeout(
        &self,
        _timeout: Duration,
    ) -> Result<Box<dyn UpstreamConnection>, UpstreamError> {
        self.connect()
    }

    fn connect_for_owner(
        &self,
        _owner: Option<&str>,
        timeout: Duration,
    ) -> Result<Box<dyn UpstreamConnection>, UpstreamError> {
        self.connect_with_timeout(timeout)
    }
}

/// Build a `rustls` client configuration backed by `aws-lc-rs` (with post-quantum
/// hybrid key exchange `X25519MLKEM768`) and Mozilla WebPKI roots.
pub fn build_rustls_client_config() -> Result<Arc<ClientConfig>, UpstreamError> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| UpstreamError::Unavailable(format!("TLS init failed: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn is_loopback_http_url(url: &str) -> bool {
    let rest = if let Some(r) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    {
        r
    } else {
        let lower = url.to_ascii_lowercase();
        if let Some(r) = lower.strip_prefix("http://") {
            &url[url.len() - r.len()..]
        } else if let Some(r) = lower.strip_prefix("https://") {
            &url[url.len() - r.len()..]
        } else {
            return false;
        }
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        let valid_tail = tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if !valid_tail {
            return false;
        }
        ipv6.to_ascii_lowercase()
    } else {
        host_port
            .split_once(':')
            .map(|(h, _)| h)
            .unwrap_or(host_port)
            .to_ascii_lowercase()
    };
    matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

fn validate_owner_segment(owner: &str) -> Result<String, UpstreamError> {
    if owner.is_empty()
        || owner.len() > 100
        || owner == "."
        || owner == ".."
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(UpstreamError::Unavailable(format!(
            "invalid repository owner segment: {owner}"
        )));
    }
    Ok(owner.to_ascii_lowercase())
}

/// Build a `ureq::Agent` with redirects disabled sharing the `aws-lc-rs` + `webpki-roots` stack.
pub fn build_http_agent(timeout: Duration) -> Result<ureq::Agent, UpstreamError> {
    build_http_agent_with_proxy(timeout, true)
}

/// Build a `ureq::Agent` for `url`, bypassing environment proxies for loopback HTTP(S) targets.
pub fn build_http_agent_for_url(
    url: &str,
    timeout: Duration,
) -> Result<ureq::Agent, UpstreamError> {
    build_http_agent_with_proxy(timeout, !is_loopback_http_url(url))
}

fn build_http_agent_with_proxy(
    timeout: Duration,
    use_env_proxy: bool,
) -> Result<ureq::Agent, UpstreamError> {
    // Install aws-lc-rs as default BEFORE building ureq's rustls TlsConfig.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::Rustls)
                .root_certs(ureq::tls::RootCerts::WebPki)
                .build(),
        );
    if !use_env_proxy {
        builder = builder.proxy(None);
    }
    Ok(ureq::Agent::new_with_config(builder.build()))
}

const MAX_SANITIZED_ERROR_CHARS: usize = 256;
const SECRET_TOKEN_PREFIXES: &[&str] = &["wfg_", "ghu_", "ghp_", "gho_", "ghs_", "github_pat_"];

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Sanitize upstream error detail text by replacing ASCII control characters
/// with spaces, redacting known credential prefixes and `Bearer` tokens, and
/// capping the output length at 256 characters.
#[must_use]
pub fn sanitize_error_detail(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            let code = ch as u32;
            if code <= 0x1F || code == 0x7F {
                ' '
            } else {
                ch
            }
        })
        .collect();

    let mut out = String::with_capacity(cleaned.len().min(MAX_SANITIZED_ERROR_CHARS));
    let bytes = cleaned.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &cleaned[i..];

        // Redact case-insensitive `Bearer <token>` sequences.
        if bytes.len() - i >= 7
            && rest.as_bytes()[..6].eq_ignore_ascii_case(b"bearer")
            && bytes[i + 6].is_ascii_whitespace()
        {
            out.push_str(&cleaned[i..i + 6]);
            i += 6;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                out.push(bytes[i] as char);
                i += 1;
            }
            let tok_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i > tok_start {
                out.push_str("[REDACTED]");
            }
            continue;
        }

        // Redact credential prefixes followed by [A-Za-z0-9_-]+.
        let matched_prefix = SECRET_TOKEN_PREFIXES.iter().find(|prefix| {
            rest.starts_with(*prefix)
                && i.checked_sub(1)
                    .is_none_or(|prev| !is_token_char(bytes[prev]))
                && bytes
                    .get(i + prefix.len())
                    .is_some_and(|next| is_token_char(*next))
        });
        if let Some(prefix) = matched_prefix {
            i += prefix.len();
            while i < bytes.len() && is_token_char(bytes[i]) {
                i += 1;
            }
            out.push_str("[REDACTED]");
            continue;
        }

        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out.trim().chars().take(MAX_SANITIZED_ERROR_CHARS).collect()
}

fn read_json_or_http_error<T: DeserializeOwned>(
    mut resp: ureq::http::Response<ureq::Body>,
    label: &str,
) -> Result<T, UpstreamError> {
    let status = resp.status();
    if !status.is_success() {
        let code = status.as_u16();
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(
            &mut std::io::Read::take(resp.body_mut().as_reader(), 4096),
            &mut buf,
        );
        let parsed = serde_json::from_slice::<serde_json::Value>(&buf).ok();
        let err_code = parsed
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let err_desc = parsed
            .as_ref()
            .and_then(|v| v.get("error_description").or_else(|| v.get("message")))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let detail = match (err_code, err_desc) {
            (Some("no_authorized_installations" | "no_authorized_repos"), _) => {
                "no GitHub App installation found for this account; install the wait-for-git GitHub App on at least one repository first".to_owned()
            }
            (Some(c), Some(d)) => sanitize_error_detail(&format!("{c}: {d}")),
            (Some(c), None) => sanitize_error_detail(c),
            (None, Some(d)) => sanitize_error_detail(d),
            (None, None) => format!("HTTP {code}"),
        };
        let msg = if detail.starts_with("HTTP ") {
            format!("{label} failed ({detail})")
        } else {
            format!("{label} failed (HTTP {code}): {detail}")
        };
        return if code == 401 || code == 403 {
            Err(UpstreamError::AuthFailed(msg))
        } else {
            Err(UpstreamError::Unavailable(msg))
        };
    }
    resp.body_mut()
        .read_json::<T>()
        .map_err(|e| UpstreamError::Protocol(format!("invalid JSON response: {e}")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpApiError {
    pub status: Option<u16>,
    pub error_code: Option<String>,
    pub message: String,
}

impl fmt::Display for HttpApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for HttpApiError {}

fn read_json_or_api_error<T: DeserializeOwned>(
    mut resp: ureq::http::Response<ureq::Body>,
    label: &str,
) -> Result<T, HttpApiError> {
    let status = resp.status();
    if !status.is_success() {
        let code = status.as_u16();
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(
            &mut std::io::Read::take(resp.body_mut().as_reader(), 4096),
            &mut buf,
        );
        let parsed = serde_json::from_slice::<serde_json::Value>(&buf).ok();
        let err_code = parsed
            .as_ref()
            .and_then(|v| v.get("error").or_else(|| v.get("reason")))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(sanitize_error_detail);
        let err_desc = parsed
            .as_ref()
            .and_then(|v| {
                v.get("error_description")
                    .or_else(|| v.get("message"))
                    .or_else(|| v.get("detail"))
            })
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(sanitize_error_detail);
        let message = match (&err_code, &err_desc) {
            (Some(c), Some(d)) => format!("{label} failed (HTTP {code}): {c}: {d}"),
            (Some(c), None) => format!("{label} failed (HTTP {code}): {c}"),
            (None, Some(d)) => format!("{label} failed (HTTP {code}): {d}"),
            (None, None) => format!("{label} failed (HTTP {code})"),
        };
        return Err(HttpApiError {
            status: Some(code),
            error_code: err_code,
            message,
        });
    }
    resp.body_mut().read_json::<T>().map_err(|e| HttpApiError {
        status: Some(status.as_u16()),
        error_code: Some("invalid_json".to_owned()),
        message: format!("invalid JSON response: {e}"),
    })
}

pub fn http_get_json_status<T: DeserializeOwned>(
    url: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<T, HttpApiError> {
    let agent = build_http_agent_for_url(url, timeout).map_err(|e| HttpApiError {
        status: None,
        error_code: None,
        message: e.to_string(),
    })?;
    let mut req = agent.get(url).header("Accept", "application/json");
    if let Some(tok) = bearer_token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let resp = req.call().map_err(|e| HttpApiError {
        status: None,
        error_code: Some("network_error".to_owned()),
        message: format!("HTTP GET failed: {e}"),
    })?;
    read_json_or_api_error(resp, "HTTP GET")
}

pub fn http_post_json_status<B: Serialize, T: DeserializeOwned>(
    url: &str,
    body: &B,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<T, HttpApiError> {
    let agent = build_http_agent_for_url(url, timeout).map_err(|e| HttpApiError {
        status: None,
        error_code: None,
        message: e.to_string(),
    })?;
    let mut req = agent.post(url).header("Accept", "application/json");
    if let Some(tok) = bearer_token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let resp = req.send_json(body).map_err(|e| HttpApiError {
        status: None,
        error_code: Some("network_error".to_owned()),
        message: format!("HTTP POST failed: {e}"),
    })?;
    read_json_or_api_error(resp, "HTTP POST")
}

pub fn http_delete_json_status<T: DeserializeOwned>(
    url: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<T, HttpApiError> {
    let agent = build_http_agent_for_url(url, timeout).map_err(|e| HttpApiError {
        status: None,
        error_code: None,
        message: e.to_string(),
    })?;
    let mut req = agent.delete(url).header("Accept", "application/json");
    if let Some(tok) = bearer_token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let resp = req.call().map_err(|e| HttpApiError {
        status: None,
        error_code: Some("network_error".to_owned()),
        message: format!("HTTP DELETE failed: {e}"),
    })?;
    read_json_or_api_error(resp, "HTTP DELETE")
}

pub fn http_delete_json<T: DeserializeOwned>(
    url: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<T, UpstreamError> {
    http_delete_json_status(url, bearer_token, timeout).map_err(|err| match err.status {
        Some(401 | 403) => UpstreamError::AuthFailed(err.message),
        _ => UpstreamError::Unavailable(err.message),
    })
}

pub fn http_get_json<T: DeserializeOwned>(
    url: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<T, UpstreamError> {
    let agent = build_http_agent_for_url(url, timeout)?;
    let mut req = agent.get(url);
    if let Some(tok) = bearer_token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let resp = req
        .call()
        .map_err(|e| UpstreamError::Unavailable(format!("HTTP GET failed: {e}")))?;
    read_json_or_http_error(resp, "HTTP GET")
}

pub fn http_post_json<B: Serialize, T: DeserializeOwned>(
    url: &str,
    body: &B,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<T, UpstreamError> {
    let agent = build_http_agent_for_url(url, timeout)?;
    let mut req = agent.post(url).header("Accept", "application/json");
    if let Some(tok) = bearer_token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let resp = req
        .send_json(body)
        .map_err(|e| UpstreamError::Unavailable(format!("HTTP POST failed: {e}")))?;
    read_json_or_http_error(resp, "HTTP POST")
}

pub fn http_post_form_json<T: DeserializeOwned>(
    url: &str,
    params: &[(&str, &str)],
    timeout: Duration,
) -> Result<T, UpstreamError> {
    let agent = build_http_agent_for_url(url, timeout)?;
    let resp = agent
        .post(url)
        .header("Accept", "application/json")
        .send_form(params.iter().copied())
        .map_err(|e| UpstreamError::Unavailable(format!("HTTP form POST failed: {e}")))?;
    read_json_or_http_error(resp, "HTTP form POST")
}

/// Convert a validated `http(s)://` or `ws(s)://` Gateway base URL into its `/v1/connect` WebSocket URL.
pub fn gateway_ws_url(gateway_url: &str) -> Result<String, UpstreamError> {
    let validated =
        validate_gateway_url(gateway_url).map_err(|e| UpstreamError::Unavailable(e.to_string()))?;
    let ws_base = if let Some(rest) = validated.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = validated.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        validated
    };
    if ws_base.ends_with("/v1/connect") {
        Ok(ws_base)
    } else {
        Ok(format!("{ws_base}/v1/connect"))
    }
}

/// Real Gateway WebSocket connector using `Authorization: Bearer` header only.
#[derive(Clone)]
pub struct GatewayConnector {
    ws_url: String,
    api_key: Zeroizing<String>,
    connect_timeout: Duration,
}

impl fmt::Debug for GatewayConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayConnector")
            .field("ws_url", &self.ws_url)
            .field("api_key", &"[REDACTED]")
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl GatewayConnector {
    pub fn new(
        gateway_url: &str,
        api_key: impl Into<String>,
        connect_timeout: Duration,
    ) -> Result<Self, UpstreamError> {
        let ws_url = gateway_ws_url(gateway_url)?;
        let key = api_key.into();
        validate_machine_key(&key).map_err(|e| UpstreamError::AuthFailed(e.to_string()))?;
        Ok(Self {
            ws_url,
            api_key: Zeroizing::new(key),
            connect_timeout,
        })
    }

    #[must_use]
    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    pub fn ws_url_for_owner(&self, owner: Option<&str>) -> Result<String, UpstreamError> {
        match owner {
            Some(raw) => {
                let normalized = validate_owner_segment(raw)?;
                Ok(format!("{}?owner={normalized}", self.ws_url))
            }
            None => Ok(self.ws_url.clone()),
        }
    }
}

struct WsConnection {
    socket: WebSocket<MaybeTlsStream<TcpStream>>,
    last_read_timeout: Option<Duration>,
}

impl WsConnection {
    fn set_read_timeout(&mut self, timeout: Duration) {
        if self.last_read_timeout == Some(timeout) {
            return;
        }
        let tcp = match self.socket.get_mut() {
            MaybeTlsStream::Plain(s) => Some(s),
            MaybeTlsStream::Rustls(s) => Some(s.get_mut()),
            _ => None,
        };
        if let Some(stream) = tcp {
            let _ = stream.set_read_timeout(Some(timeout));
            self.last_read_timeout = Some(timeout);
        }
    }
}

impl UpstreamConnection for WsConnection {
    fn send_frame(&mut self, frame: &GatewayClientFrame) -> Result<(), UpstreamError> {
        let text = serde_json::to_string(frame)
            .map_err(|e| UpstreamError::Protocol(format!("serialize client frame: {e}")))?;
        self.socket
            .send(Message::Text(text.into()))
            .map_err(|e| UpstreamError::Disconnected(e.to_string()))
    }

    fn recv_frame(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<GatewayServerFrame>, UpstreamError> {
        let started = Instant::now();
        let remaining = timeout;
        self.set_read_timeout(remaining);
        match self.socket.read() {
            Ok(Message::Text(text)) => {
                let parsed: GatewayServerFrame = serde_json::from_str(&text)
                    .map_err(|e| UpstreamError::Protocol(format!("invalid server frame: {e}")))?;
                Ok(Some(parsed))
            }
            Ok(Message::Binary(bin)) => {
                let parsed: GatewayServerFrame = serde_json::from_slice(&bin)
                    .map_err(|e| UpstreamError::Protocol(format!("invalid binary frame: {e}")))?;
                Ok(Some(parsed))
            }
            Ok(Message::Ping(payload)) => {
                let _ = self.socket.send(Message::Pong(payload));
                Ok(Some(GatewayServerFrame::Pong))
            }
            Ok(Message::Pong(_)) => Ok(Some(GatewayServerFrame::Pong)),
            Ok(Message::Close(frame)) => {
                if let Some(cf) = frame {
                    let code = u16::from(cf.code);
                    if code == wfg_proto::ROTATE_CLOSE_CODE {
                        return Ok(Some(GatewayServerFrame::Rotate {
                            reason: Some(cf.reason.to_string()),
                            close_code: Some(wfg_proto::ROTATE_CLOSE_CODE),
                        }));
                    }
                    if code == u16::from(CloseCode::Policy) {
                        let reason = if cf.reason.is_empty() {
                            "policy violation".to_owned()
                        } else {
                            cf.reason.to_string()
                        };
                        return Err(UpstreamError::AuthFailed(reason));
                    }
                }
                Err(UpstreamError::Disconnected(
                    "server closed connection".to_owned(),
                ))
            }
            Ok(Message::Frame(_)) => {
                let _ = started;
                Ok(None)
            }
            Err(tungstenite::Error::Io(ref err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                Err(UpstreamError::Disconnected("connection closed".to_owned()))
            }
            Err(e) => Err(UpstreamError::Disconnected(e.to_string())),
        }
    }

    fn close(&mut self) {
        let _ = self.socket.close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "shutdown".into(),
        }));
    }
}

impl UpstreamConnector for GatewayConnector {
    fn connect(&self) -> Result<Box<dyn UpstreamConnection>, UpstreamError> {
        self.connect_with_timeout(self.connect_timeout)
    }

    fn connect_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Box<dyn UpstreamConnection>, UpstreamError> {
        self.connect_for_owner(None, timeout)
    }

    fn connect_for_owner(
        &self,
        owner: Option<&str>,
        timeout: Duration,
    ) -> Result<Box<dyn UpstreamConnection>, UpstreamError> {
        let effective_timeout = self
            .connect_timeout
            .min(timeout)
            .max(Duration::from_millis(50));
        let target_ws_url = self.ws_url_for_owner(owner)?;
        let mut request = target_ws_url
            .into_client_request()
            .map_err(|e| UpstreamError::Unavailable(format!("invalid WS request: {e}")))?;

        let bearer = Zeroizing::new(format!("Bearer {}", self.api_key.as_str()));
        let auth_val = HeaderValue::from_str(bearer.as_str())
            .map_err(|_| UpstreamError::AuthFailed("invalid bearer token format".to_owned()))?;
        request.headers_mut().insert(AUTHORIZATION, auth_val);

        let uri = request.uri();
        let raw_host = uri
            .host()
            .ok_or_else(|| UpstreamError::Unavailable("missing host in gateway URL".to_owned()))?;
        let host = raw_host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_owned();
        let is_tls = uri.scheme_str() == Some("wss");
        let port = uri.port_u16().unwrap_or(if is_tls { 443 } else { 80 });

        let addrs = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
            .map_err(|e| UpstreamError::Unavailable(format!("resolve {host}:{port}: {e}")))?;
        let mut last_err = None;
        let mut tcp = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, effective_timeout) {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = tcp.ok_or_else(|| {
            UpstreamError::Unavailable(format!(
                "connect {host}:{port}: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no addresses".to_owned())
            ))
        })?;
        let _ = stream.set_read_timeout(Some(effective_timeout));
        let _ = stream.set_write_timeout(Some(effective_timeout));

        let connector = if is_tls {
            let tls_cfg = build_rustls_client_config()?;
            Some(Connector::Rustls(tls_cfg))
        } else {
            Some(Connector::Plain)
        };

        let mut ws_config = WebSocketConfig::default();
        ws_config.max_message_size = Some(MAX_WS_MESSAGE_BYTES);
        ws_config.max_frame_size = Some(MAX_WS_MESSAGE_BYTES);

        let (socket, response) =
            client_tls_with_config(request, stream, Some(ws_config), connector).map_err(
                |e| match e {
                    tungstenite::HandshakeError::Failure(tungstenite::Error::Http(resp))
                        if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 =>
                    {
                        UpstreamError::AuthFailed(format!(
                            "gateway rejected token (HTTP {})",
                            resp.status()
                        ))
                    }
                    other => {
                        UpstreamError::Unavailable(format!("WebSocket handshake failed: {other}"))
                    }
                },
            )?;
        if response.status().as_u16() == 401 || response.status().as_u16() == 403 {
            return Err(UpstreamError::AuthFailed(format!(
                "gateway rejected token (HTTP {})",
                response.status()
            )));
        }
        Ok(Box::new(WsConnection {
            socket,
            last_read_timeout: Some(effective_timeout),
        }))
    }
}

/// Deterministic in-process mock upstream for testing rotations, silent peers,
/// settle windows, disconnects, and concurrent waiters without network access.
#[derive(Debug, Clone)]
pub enum MockAction {
    Frame(GatewayServerFrame),
    Sleep(Duration),
    Disconnect,
    AuthFailed(String),
}

#[derive(Default)]
struct MockSharedState {
    scripts: VecDeque<VecDeque<MockAction>>,
    sent_frames: Vec<Vec<GatewayClientFrame>>,
    connected_owners: Vec<Option<String>>,
    closed_connections: usize,
    total_connections: usize,
    fail_connect_count: usize,
    fail_next_connect_only: VecDeque<bool>,
}

#[derive(Clone, Default)]
pub struct MockUpstreamConnector {
    state: Arc<Mutex<MockSharedState>>,
}

impl MockUpstreamConnector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_connection_script(&self, actions: Vec<MockAction>) {
        let mut guard = self.state.lock().expect("mock lock");
        guard.scripts.push_back(actions.into_iter().collect());
    }

    pub fn set_fail_next_connects(&self, count: usize) {
        let mut guard = self.state.lock().expect("mock lock");
        guard.fail_connect_count = count;
    }

    pub fn push_connect_outcomes(&self, should_fail: Vec<bool>) {
        let mut guard = self.state.lock().expect("mock lock");
        guard.fail_next_connect_only.extend(should_fail);
    }

    #[must_use]
    pub fn total_connections(&self) -> usize {
        self.state.lock().expect("mock lock").total_connections
    }

    #[must_use]
    pub fn closed_connections(&self) -> usize {
        self.state.lock().expect("mock lock").closed_connections
    }

    #[must_use]
    pub fn connected_owners(&self) -> Vec<Option<String>> {
        self.state
            .lock()
            .expect("mock lock")
            .connected_owners
            .clone()
    }

    #[must_use]
    pub fn sent_frames_for(&self, conn_idx: usize) -> Vec<GatewayClientFrame> {
        self.state
            .lock()
            .expect("mock lock")
            .sent_frames
            .get(conn_idx)
            .cloned()
            .unwrap_or_default()
    }
}

struct MockConnection {
    conn_idx: usize,
    state: Arc<Mutex<MockSharedState>>,
    script: VecDeque<MockAction>,
    closed: bool,
}

impl UpstreamConnection for MockConnection {
    fn send_frame(&mut self, frame: &GatewayClientFrame) -> Result<(), UpstreamError> {
        if self.closed {
            return Err(UpstreamError::Disconnected("mock closed".to_owned()));
        }
        let mut guard = self.state.lock().expect("mock lock");
        if let Some(log) = guard.sent_frames.get_mut(self.conn_idx) {
            log.push(frame.clone());
        }
        Ok(())
    }

    fn recv_frame(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<GatewayServerFrame>, UpstreamError> {
        if self.closed {
            return Err(UpstreamError::Disconnected("mock closed".to_owned()));
        }
        match self.script.pop_front() {
            Some(MockAction::Frame(frame)) => Ok(Some(frame)),
            Some(MockAction::Sleep(dur)) => {
                std::thread::sleep(dur.min(timeout));
                Ok(None)
            }
            Some(MockAction::Disconnect) => {
                self.closed = true;
                Err(UpstreamError::Disconnected("mock disconnect".to_owned()))
            }
            Some(MockAction::AuthFailed(reason)) => {
                self.closed = true;
                Err(UpstreamError::AuthFailed(reason))
            }
            None => {
                std::thread::sleep(timeout.min(Duration::from_millis(5)));
                Ok(None)
            }
        }
    }

    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            let mut guard = self.state.lock().expect("mock lock");
            guard.closed_connections += 1;
        }
    }
}

impl UpstreamConnector for MockUpstreamConnector {
    fn connect(&self) -> Result<Box<dyn UpstreamConnection>, UpstreamError> {
        let mut guard = self.state.lock().expect("mock lock");
        if let Some(should_fail) = guard.fail_next_connect_only.pop_front()
            && should_fail
        {
            return Err(UpstreamError::Unavailable(
                "mock scheduled connect failure".to_owned(),
            ));
        }
        if guard.fail_connect_count > 0 {
            guard.fail_connect_count -= 1;
            return Err(UpstreamError::Unavailable(
                "mock connect failure".to_owned(),
            ));
        }
        let conn_idx = guard.total_connections;
        guard.total_connections += 1;
        guard.sent_frames.push(Vec::new());
        let script = guard.scripts.pop_front().unwrap_or_default();
        Ok(Box::new(MockConnection {
            conn_idx,
            state: Arc::clone(&self.state),
            script,
            closed: false,
        }))
    }

    fn connect_for_owner(
        &self,
        owner: Option<&str>,
        _timeout: Duration,
    ) -> Result<Box<dyn UpstreamConnection>, UpstreamError> {
        {
            let mut guard = self.state.lock().expect("mock lock");
            guard
                .connected_owners
                .push(owner.map(str::to_ascii_lowercase));
        }
        self.connect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn detects_loopback_http_urls_and_bypasses_env_proxy() {
        for url in [
            "http://127.0.0.1:8787/v1/auth/exchange",
            "https://127.0.0.1:8443/healthz",
            "http://localhost:8787",
            "HTTPS://LOCALHOST/v1/keys",
            "http://[::1]:8787/login/device/code",
            "http://[::1]/test",
        ] {
            assert!(is_loopback_http_url(url), "expected loopback for {url}");
            let agent = build_http_agent_for_url(url, Duration::from_secs(2)).expect("agent");
            assert!(
                agent.config().proxy().is_none(),
                "loopback agent must disable env proxy for {url}"
            );
        }

        for url in [
            "https://api.github.com/user",
            "https://waitforgit.dev/v1/auth/exchange",
            "http://example.com/hook",
            "ws://127.0.0.1:8787/v1/connect",
            "http://[::1]evil.com/",
            "http://[::1]:abc/",
        ] {
            assert!(
                !is_loopback_http_url(url),
                "expected non-loopback for {url}"
            );
        }
    }

    #[test]
    fn ws_close_1008_maps_to_auth_failed_preserving_reason() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ws");
        let addr = listener.local_addr().expect("local addr");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut ws = tungstenite::accept(stream).expect("accept ws");
            let _ = ws.close(Some(CloseFrame {
                code: CloseCode::Policy,
                reason: "key_revoked".into(),
            }));
        });

        let connector = GatewayConnector::new(
            &format!("http://{addr}"),
            "wfg_test_key_123456",
            Duration::from_secs(2),
        )
        .expect("connector");
        let mut conn = connector
            .connect_for_owner(Some("acme"), Duration::from_secs(2))
            .expect("connect");
        let err = conn
            .recv_frame(Duration::from_secs(2))
            .expect_err("expected AuthFailed");
        assert_eq!(err, UpstreamError::AuthFailed("key_revoked".to_owned()));
        server.join().expect("server thread");
    }

    #[test]
    fn ws_connects_over_ipv6_loopback_when_available() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        let addr = listener.local_addr().expect("local addr");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut ws = tungstenite::accept(stream).expect("accept ws");
            let _ = ws.close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "done".into(),
            }));
        });

        let connector = GatewayConnector::new(
            &format!("http://[::1]:{}", addr.port()),
            "wfg_test_key_123456",
            Duration::from_secs(2),
        )
        .expect("connector");
        let mut conn = connector
            .connect_for_owner(Some("acme"), Duration::from_secs(2))
            .expect("ipv6 connect");
        conn.close();
        server.join().expect("server thread");
    }

    #[test]
    fn loopback_http_helpers_talk_to_ephemeral_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
        });

        let base = format!("http://{addr}");
        let v1: serde_json::Value =
            http_get_json(&format!("{base}/get"), None, Duration::from_secs(2)).expect("get");
        assert_eq!(v1["ok"], true);
        let v2: serde_json::Value = http_post_json(
            &format!("{base}/post"),
            &serde_json::json!({"a": 1}),
            None,
            Duration::from_secs(2),
        )
        .expect("post");
        assert_eq!(v2["ok"], true);
        let v3: serde_json::Value = http_post_form_json(
            &format!("{base}/form"),
            &[("k", "v")],
            Duration::from_secs(2),
        )
        .expect("form");
        assert_eq!(v3["ok"], true);
        server.join().expect("server thread");
    }

    #[test]
    fn http_helpers_parse_error_bodies_and_map_auth_statuses() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = thread::spawn(move || {
            for (status, body) in [
                (
                    "403 Forbidden",
                    r#"{"error":"no_authorized_installations"}"#,
                ),
                (
                    "401 Unauthorized",
                    r#"{"error":"invalid_key","error_description":"revoked"}"#,
                ),
                ("503 Service Unavailable", r#"{"message":"overloaded"}"#),
            ] {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
        });

        let base = format!("http://{addr}");
        let err1 = http_post_json::<_, serde_json::Value>(
            &format!("{base}/e1"),
            &serde_json::json!({}),
            None,
            Duration::from_secs(2),
        )
        .expect_err("expected 403 error");
        assert!(matches!(err1, UpstreamError::AuthFailed(_)));
        assert!(
            err1.to_string()
                .contains("no GitHub App installation found")
        );

        let err2 =
            http_get_json::<serde_json::Value>(&format!("{base}/e2"), None, Duration::from_secs(2))
                .expect_err("expected 401 error");
        assert!(matches!(err2, UpstreamError::AuthFailed(_)));
        assert!(err2.to_string().contains("invalid_key: revoked"));

        let err3 = http_post_form_json::<serde_json::Value>(
            &format!("{base}/e3"),
            &[("k", "v")],
            Duration::from_secs(2),
        )
        .expect_err("expected 503 error");
        assert!(matches!(err3, UpstreamError::Unavailable(_)));
        assert!(err3.to_string().contains("overloaded"));

        server.join().expect("server thread");
    }

    #[test]
    fn sanitize_error_detail_redacts_secrets_strips_controls_and_caps_length() {
        let dirty = "bad\x1b[31m\r\ntoken wfg_secret_123 ghu_abc ghp_def gho_ghi ghs_jkl github_pat_mno_99 bearer my.jwt.tok";
        let clean = sanitize_error_detail(dirty);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        for secret in [
            "wfg_secret_123",
            "ghu_abc",
            "ghp_def",
            "gho_ghi",
            "ghs_jkl",
            "github_pat_mno_99",
            "my.jwt.tok",
        ] {
            assert!(!clean.contains(secret), "leaked {secret} in {clean:?}");
        }
        assert!(clean.contains("bearer [REDACTED]"));

        let long = "x".repeat(400);
        assert_eq!(sanitize_error_detail(&long).chars().count(), 256);
    }

    #[test]
    fn gateway_connector_validates_owner_query_param() {
        let conn = GatewayConnector::new(
            "https://waitforgit.dev",
            "wfg_test_key_123456",
            Duration::from_secs(5),
        )
        .expect("connector");

        assert_eq!(
            conn.ws_url_for_owner(None).expect("none"),
            "wss://waitforgit.dev/v1/connect"
        );
        assert_eq!(
            conn.ws_url_for_owner(Some("Acme_Org-1.2")).expect("valid"),
            "wss://waitforgit.dev/v1/connect?owner=acme_org-1.2"
        );
        for bad in [
            "",
            ".",
            "..",
            "acme/repo",
            "acme?x=1",
            "acme org",
            &"a".repeat(101),
        ] {
            assert!(
                conn.ws_url_for_owner(Some(bad)).is_err(),
                "expected error for owner {bad:?}"
            );
        }
    }
}
