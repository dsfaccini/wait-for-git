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

/// Build a `ureq::Agent` with redirects disabled sharing the `aws-lc-rs` + `webpki-roots` stack.
pub fn build_http_agent(timeout: Duration) -> Result<ureq::Agent, UpstreamError> {
    // Install aws-lc-rs as default BEFORE building ureq's rustls TlsConfig.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::Rustls)
                .root_certs(ureq::tls::RootCerts::WebPki)
                .build(),
        )
        .build();
    Ok(ureq::Agent::new_with_config(config))
}

pub fn http_get_json<T: DeserializeOwned>(
    url: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<T, UpstreamError> {
    let agent = build_http_agent(timeout)?;
    let mut req = agent.get(url);
    if let Some(tok) = bearer_token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let mut resp = req
        .call()
        .map_err(|e| UpstreamError::Unavailable(format!("HTTP GET failed: {e}")))?;
    resp.body_mut()
        .read_json::<T>()
        .map_err(|e| UpstreamError::Protocol(format!("invalid JSON response: {e}")))
}

pub fn http_post_json<B: Serialize, T: DeserializeOwned>(
    url: &str,
    body: &B,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<T, UpstreamError> {
    let agent = build_http_agent(timeout)?;
    let mut req = agent.post(url).header("Accept", "application/json");
    if let Some(tok) = bearer_token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let mut resp = req
        .send_json(body)
        .map_err(|e| UpstreamError::Unavailable(format!("HTTP POST failed: {e}")))?;
    resp.body_mut()
        .read_json::<T>()
        .map_err(|e| UpstreamError::Protocol(format!("invalid JSON response: {e}")))
}

pub fn http_post_form_json<T: DeserializeOwned>(
    url: &str,
    params: &[(&str, &str)],
    timeout: Duration,
) -> Result<T, UpstreamError> {
    let agent = build_http_agent(timeout)?;
    let mut resp = agent
        .post(url)
        .header("Accept", "application/json")
        .send_form(params.iter().copied())
        .map_err(|e| UpstreamError::Unavailable(format!("HTTP form POST failed: {e}")))?;
    resp.body_mut()
        .read_json::<T>()
        .map_err(|e| UpstreamError::Protocol(format!("invalid JSON response: {e}")))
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
                if let Some(cf) = frame
                    && u16::from(cf.code) == wfg_proto::ROTATE_CLOSE_CODE
                {
                    return Ok(Some(GatewayServerFrame::Rotate {
                        reason: Some(cf.reason.to_string()),
                        close_code: Some(wfg_proto::ROTATE_CLOSE_CODE),
                    }));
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
        let effective_timeout = self
            .connect_timeout
            .min(timeout)
            .max(Duration::from_millis(50));
        let mut request = self
            .ws_url
            .clone()
            .into_client_request()
            .map_err(|e| UpstreamError::Unavailable(format!("invalid WS request: {e}")))?;

        let bearer = Zeroizing::new(format!("Bearer {}", self.api_key.as_str()));
        let auth_val = HeaderValue::from_str(bearer.as_str())
            .map_err(|_| UpstreamError::AuthFailed("invalid bearer token format".to_owned()))?;
        request.headers_mut().insert(AUTHORIZATION, auth_val);

        let uri = request.uri();
        let host = uri
            .host()
            .ok_or_else(|| UpstreamError::Unavailable("missing host in gateway URL".to_owned()))?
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
}

#[derive(Default)]
struct MockSharedState {
    scripts: VecDeque<VecDeque<MockAction>>,
    sent_frames: Vec<Vec<GatewayClientFrame>>,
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
}
