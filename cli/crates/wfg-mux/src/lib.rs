use std::fmt;
use std::io;

pub mod engine;
pub mod security;
pub mod transport;

pub use engine::{
    BoundedDedup, DEFAULT_DEDUP_CAPACITY, DEFAULT_MAX_BUFFERED_EVENTS, DEFAULT_MAX_WAITERS,
    DEFAULT_ROTATE_SECS, MuxConfig, MuxDaemon, MuxStats, SILENT_PEER_DROP_SECS,
    build_wire_wait_target, run_direct_subscription, run_direct_subscription_with_callback,
    send_mux_request, subscribe_with_fallback, subscribe_with_fallback_streaming,
};
pub use security::{
    FileLockGuard, SocketLockGuard, acquire_file_lock, append_file_0600, check_not_symlink_target,
    current_euid, default_socket_path, ensure_secure_dir, install_shutdown_handlers, ping_socket,
    prepare_bind_socket, read_regular_file_0600_bounded, read_regular_file_nofollow,
    read_secure_file_0600, set_socket_permissions_0600, shutdown_requested, socket_identity,
    unlink_if_same_socket, verify_peer_uid, verify_secure_dir, verify_socket_file,
    verify_user_owned_dir, write_file_atomic_0600, write_file_atomic_in_user_dir,
    write_file_atomic_mode,
};
pub use transport::{
    GatewayConnector, HttpApiError, MAX_WS_MESSAGE_BYTES, MockAction, MockUpstreamConnector,
    UpstreamConnection, UpstreamConnector, UpstreamError, build_http_agent,
    build_rustls_client_config, gateway_ws_url, http_delete_json, http_delete_json_status,
    http_get_json, http_get_json_status, http_post_form_json, http_post_json,
    http_post_json_status, sanitize_error_detail,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxError {
    AlreadyRunning(String),
    NotFound(String),
    Security(String),
    Protocol(String),
    Io(String),
    IoKind(io::ErrorKind, String),
    Upstream(String),
}

impl fmt::Display for MuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning(p) => write!(f, "Local Multiplexer already running at {p}"),
            Self::NotFound(s) => write!(f, "not found: {s}"),
            Self::Security(s) => write!(f, "security check failed: {s}"),
            Self::Protocol(s) => write!(f, "protocol error: {s}"),
            Self::Io(s) | Self::IoKind(_, s) => write!(f, "I/O error: {s}"),
            Self::Upstream(s) => write!(f, "upstream error: {s}"),
        }
    }
}

impl std::error::Error for MuxError {}
