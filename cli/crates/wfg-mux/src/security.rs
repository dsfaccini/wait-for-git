use std::fs::{self, OpenOptions};
use std::io::{BufReader, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wfg_proto::{MAX_IPC_FRAME_BYTES, MuxRequest, MuxResponse, read_ipc_frame, write_ipc_frame};

use crate::MuxError;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Register signal handlers for `SIGINT` and `SIGTERM` and reset the shutdown flag.
pub fn install_shutdown_handlers() -> &'static AtomicBool {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
    }
    &SHUTDOWN_REQUESTED
}

#[must_use]
pub fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Resolve the per-user Unix domain socket path without placing a bare socket in `/tmp`.
#[must_use]
pub fn default_socket_path() -> PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        return PathBuf::from(runtime_dir).join("wfg.sock");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("wfg")
            .join("wfg.sock");
    }
    let uid = current_euid();
    std::env::temp_dir()
        .join(format!("wfg-{uid}"))
        .join("wfg.sock")
}

/// Verify an existing directory is a real directory (not a symlink), owned by
/// the current effective UID, and not group- or world-writable.
pub fn verify_secure_dir(dir: &Path) -> Result<(), MuxError> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| MuxError::Security(format!("stat directory {}: {e}", dir.display())))?;
    if meta.file_type().is_symlink() {
        return Err(MuxError::Security(format!(
            "refusing symlink directory {}",
            dir.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Err(MuxError::Security(format!(
            "expected directory at {}",
            dir.display()
        )));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(MuxError::Security(format!(
            "directory {} owned by uid {} (expected {euid})",
            dir.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(MuxError::Security(format!(
            "directory {} has insecure mode {mode:04o} (group/world writable)",
            dir.display()
        )));
    }
    Ok(())
}

/// Ensure a directory exists with `0700` permissions, refusing symlinks at the target.
pub fn ensure_secure_dir(dir: &Path) -> Result<(), MuxError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(MuxError::Security(format!(
                "refusing symlink directory {}",
                dir.display()
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(MuxError::Security(format!(
                "expected directory at {}",
                dir.display()
            )));
        }
        let euid = current_euid();
        if meta.uid() != euid {
            return Err(MuxError::Security(format!(
                "directory {} owned by uid {} (expected {euid})",
                dir.display(),
                meta.uid()
            )));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| MuxError::Security(format!("chmod 0700 {}: {e}", dir.display())))?;
        return verify_secure_dir(dir);
    }

    fs::create_dir_all(dir)
        .map_err(|e| MuxError::Io(format!("create directory {}: {e}", dir.display())))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| MuxError::Security(format!("chmod 0700 {}: {e}", dir.display())))?;
    verify_secure_dir(dir)
}

/// Verify an existing socket file is a real Unix socket (not a symlink), owned by
/// the current effective UID, and not group- or world-writable (and optionally `0600`).
pub fn verify_socket_file(path: &Path, require_strict_mode: bool) -> Result<(), MuxError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| MuxError::Security(format!("stat socket {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(MuxError::Security(format!(
            "refusing symlink socket {}",
            path.display()
        )));
    }
    if !meta.file_type().is_socket() {
        return Err(MuxError::Security(format!(
            "refusing non-socket path {}",
            path.display()
        )));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(MuxError::Security(format!(
            "socket {} owned by uid {} (expected {euid})",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if require_strict_mode && mode & 0o077 != 0 {
        return Err(MuxError::Security(format!(
            "socket {} has overly broad mode {mode:04o} (expected 0600)",
            path.display()
        )));
    }
    if mode & 0o022 != 0 {
        return Err(MuxError::Security(format!(
            "socket {} is group/world writable ({mode:04o})",
            path.display()
        )));
    }
    Ok(())
}

/// Set Unix socket permissions to `0600`.
pub fn set_socket_permissions_0600(path: &Path) -> Result<(), MuxError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| MuxError::Security(format!("stat socket {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(MuxError::Security(format!(
            "refusing chmod on non-socket {}",
            path.display()
        )));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| MuxError::Security(format!("chmod 0600 {}: {e}", path.display())))
}

/// Probe whether a live Local Multiplexer daemon is answering `Ping` at `path`.
pub fn ping_socket(path: &Path, timeout: Duration) -> Result<MuxResponse, MuxError> {
    if let Some(parent) = path.parent() {
        verify_secure_dir(parent)?;
    }
    verify_socket_file(path, false)?;
    let mut stream = UnixStream::connect(path)
        .map_err(|e| MuxError::Io(format!("connect {}: {e}", path.display())))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    write_ipc_frame(&mut stream, &MuxRequest::Ping, MAX_IPC_FRAME_BYTES)
        .map_err(|e| MuxError::Protocol(e.to_string()))?;
    let mut reader = BufReader::new(stream);
    match read_ipc_frame::<MuxResponse, _>(&mut reader, MAX_IPC_FRAME_BYTES)
        .map_err(|e| MuxError::Protocol(e.to_string()))?
    {
        Some(resp) => Ok(resp),
        None => Err(MuxError::Io("socket closed during ping".to_owned())),
    }
}

/// Prepare a socket path for binding: ensure secure parent directory, refuse
/// symlinks/non-sockets/foreign UIDs, refuse to unlink a live daemon, and unlink
/// only verified stale socket files.
pub fn prepare_bind_socket(path: &Path) -> Result<(), MuxError> {
    let parent = path
        .parent()
        .ok_or_else(|| MuxError::Security("socket path has no parent directory".to_owned()))?;
    ensure_secure_dir(parent)?;

    if fs::symlink_metadata(path).is_ok() {
        verify_socket_file(path, false)?;
        if matches!(
            ping_socket(path, Duration::from_millis(250)),
            Ok(MuxResponse::Pong { .. })
        ) {
            return Err(MuxError::AlreadyRunning(path.display().to_string()));
        }
        fs::remove_file(path)
            .map_err(|e| MuxError::Io(format!("remove stale socket {}: {e}", path.display())))?;
    }
    Ok(())
}

/// Check that a target path is not a symlink (and neither is its parent directory),
/// returning `Ok(true)` if the file already exists as a regular file, `Ok(false)` if absent.
pub fn check_not_symlink_target(path: &Path) -> Result<bool, MuxError> {
    if let Some(parent) = path.parent()
        && let Ok(meta) = fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(MuxError::Security(format!(
            "refusing symlink parent directory {}",
            parent.display()
        )));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MuxError::Security(format!(
                    "refusing symlink target {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(MuxError::Security(format!(
                    "refusing non-regular file target {}",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MuxError::Io(format!("stat {}: {e}", path.display()))),
    }
}

/// Atomically write `contents` to `path` with mode `0600`, refusing symlinks at
/// both parent directory and destination path.
pub fn write_file_atomic_0600(path: &Path, contents: &[u8]) -> Result<(), MuxError> {
    write_file_atomic_mode(path, contents, 0o600)
}

/// Atomically write `contents` to `path` with the given Unix permission mode,
/// refusing symlinks at both parent directory and destination path.
pub fn write_file_atomic_mode(path: &Path, contents: &[u8], mode: u32) -> Result<(), MuxError> {
    let parent = path
        .parent()
        .ok_or_else(|| MuxError::Security("target path has no parent directory".to_owned()))?;
    ensure_secure_dir(parent)?;
    let _ = check_not_symlink_target(path)?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("wfg"),
        std::process::id(),
        nanos
    );
    let tmp_path = parent.join(tmp_name);

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            if self.0.exists() {
                let _ = fs::remove_file(&self.0);
            }
        }
    }
    let guard = TempCleanup(tmp_path.clone());

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| MuxError::Io(format!("create temp file {}: {e}", tmp_path.display())))?;

    file.write_all(contents)
        .map_err(|e| MuxError::Io(format!("write temp file {}: {e}", tmp_path.display())))?;
    file.sync_all()
        .map_err(|e| MuxError::Io(format!("sync temp file {}: {e}", tmp_path.display())))?;
    drop(file);

    // Re-check target immediately before rename.
    let _ = check_not_symlink_target(path)?;
    fs::rename(&tmp_path, path).map_err(|e| {
        MuxError::Io(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ))
    })?;

    // Disarm cleanup after successful rename.
    std::mem::forget(guard);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn refuses_symlink_socket_and_regular_file_target() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let secure_sub = dir.path().join("run");
        ensure_secure_dir(&secure_sub).expect("create secure dir");

        let real_file = secure_sub.join("target.txt");
        fs::write(&real_file, b"hello").expect("write");

        let link = secure_sub.join("wfg.sock");
        symlink(&real_file, &link).expect("symlink");

        let err = prepare_bind_socket(&link).expect_err("must reject symlink");
        assert!(matches!(err, MuxError::Security(_)));

        let err = check_not_symlink_target(&link).expect_err("must reject symlink target");
        assert!(matches!(err, MuxError::Security(_)));

        let err =
            write_file_atomic_0600(&link, b"secret").expect_err("must refuse symlink overwrite");
        assert!(matches!(err, MuxError::Security(_)));
    }

    #[test]
    fn writes_atomic_file_with_0600_mode_and_0700_dir() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let cfg_dir = dir.path().join("wfg");
        let creds = cfg_dir.join("credentials.json");

        write_file_atomic_0600(&creds, br#"{"ok":true}"#).expect("atomic write");
        let d_meta = fs::symlink_metadata(&cfg_dir).expect("stat dir");
        let f_meta = fs::symlink_metadata(&creds).expect("stat file");
        assert_eq!(d_meta.permissions().mode() & 0o777, 0o700);
        assert_eq!(f_meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read_to_string(&creds).expect("read"), r#"{"ok":true}"#);
    }

    #[test]
    fn rejects_group_writable_parent_dir() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let bad_dir = dir.path().join("bad");
        fs::create_dir(&bad_dir).expect("mkdir");
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o775)).expect("chmod");

        let err = verify_secure_dir(&bad_dir).expect_err("must reject 0775");
        assert!(matches!(err, MuxError::Security(_)));
    }
}
