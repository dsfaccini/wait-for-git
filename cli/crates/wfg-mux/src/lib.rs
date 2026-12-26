use std::path::PathBuf;

pub const DEFAULT_ROTATE_SECS: u64 = 3000;
pub const SILENT_PEER_DROP_SECS: u64 = 75;

#[must_use]
pub fn default_socket_path() -> PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        return PathBuf::from(runtime_dir).join("wfg.sock");
    }
    std::env::temp_dir().join("wfg.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_non_empty_socket_path() {
        let path = default_socket_path();
        assert_eq!(path.file_name().and_then(|n| n.to_str()), Some("wfg.sock"));
    }
}
