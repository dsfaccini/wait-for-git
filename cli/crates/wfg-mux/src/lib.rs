use std::fmt;

pub mod engine;
pub mod security;
pub mod transport;

pub use engine::{
    BoundedDedup, DEFAULT_DEDUP_CAPACITY, DEFAULT_ROTATE_SECS, MuxConfig, MuxDaemon, MuxStats,
    SILENT_PEER_DROP_SECS, run_direct_subscription, send_mux_request, subscribe_with_fallback,
};
pub use security::{
    check_not_symlink_target, current_euid, default_socket_path, ensure_secure_dir,
    install_shutdown_handlers, ping_socket, prepare_bind_socket, set_socket_permissions_0600,
    verify_secure_dir, verify_socket_file, write_file_atomic_0600, write_file_atomic_mode,
};
pub use transport::{
    GatewayConnector, MockAction, MockUpstreamConnector, UpstreamConnection, UpstreamConnector,
    UpstreamError, build_http_agent, build_rustls_client_config, gateway_ws_url, http_get_json,
    http_post_form_json, http_post_json,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxError {
    AlreadyRunning(String),
    Security(String),
    Protocol(String),
    Io(String),
    Upstream(String),
}

impl fmt::Display for MuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning(p) => write!(f, "Local Multiplexer already running at {p}"),
            Self::Security(s) => write!(f, "security check failed: {s}"),
            Self::Protocol(s) => write!(f, "protocol error: {s}"),
            Self::Io(s) => write!(f, "I/O error: {s}"),
            Self::Upstream(s) => write!(f, "upstream error: {s}"),
        }
    }
}

impl std::error::Error for MuxError {}
