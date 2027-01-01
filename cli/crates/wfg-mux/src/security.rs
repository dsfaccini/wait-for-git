use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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

/// Register `SIGINT` and `SIGTERM` handlers via `sigaction` and reset the shutdown flag.
pub fn install_shutdown_handlers() -> &'static AtomicBool {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
    &SHUTDOWN_REQUESTED
}

#[must_use]
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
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

/// Open a directory with `O_DIRECTORY | O_NOFOLLOW | O_RDONLY` and verify via `fstat`
/// that it is owned by the current effective UID and not group- or world-writable.
pub fn verify_secure_dir(dir: &Path) -> Result<(), MuxError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                MuxError::NotFound(format!("directory {} not found", dir.display()))
            } else {
                MuxError::Security(format!("open directory {}: {e}", dir.display()))
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| MuxError::Security(format!("fstat directory {}: {e}", dir.display())))?;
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

/// Ensure a private directory exists with `0700` permissions, creating the leaf
/// directory atomically with `DirBuilder::new().mode(0o700)` and verifying via
/// `O_DIRECTORY | O_NOFOLLOW` + `fstat`. Refuses symlinks at target.
pub fn ensure_secure_dir(dir: &Path) -> Result<(), MuxError> {
    match verify_secure_dir(dir) {
        Ok(()) => return Ok(()),
        Err(MuxError::NotFound(_)) => {}
        Err(err) => return Err(err),
    }

    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .map_err(|e| MuxError::Io(format!("create parent {}: {e}", parent.display())))?;
    }

    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(MuxError::Io(format!(
                "create directory {}: {e}",
                dir.display()
            )));
        }
    }
    verify_secure_dir(dir)
}

/// Verify an existing socket file is a real Unix socket (not a symlink), owned by
/// the current effective UID, and not group- or world-writable (and strictly `0600`
/// when `require_strict_mode` is `true`).
pub fn verify_socket_file(path: &Path, require_strict_mode: bool) -> Result<(), MuxError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            MuxError::NotFound(format!("socket {} not found", path.display()))
        } else {
            MuxError::Security(format!("stat socket {}: {e}", path.display()))
        }
    })?;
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

/// Return `(st_dev, st_ino)` for a verified socket file.
pub fn socket_identity(path: &Path) -> Result<(u64, u64), MuxError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| MuxError::Security(format!("stat socket {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(MuxError::Security(format!(
            "expected Unix socket at {}",
            path.display()
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

/// Unlink `path` only if it still refers to the exact `(st_dev, st_ino)` socket we bound.
pub fn unlink_if_same_socket(path: &Path, expected_dev: u64, expected_ino: u64) {
    if let Ok((dev, ino)) = socket_identity(path)
        && dev == expected_dev
        && ino == expected_ino
    {
        let _ = fs::remove_file(path);
    }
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

/// Verify the peer effective UID of an accepted Unix domain socket matches `current_euid()`.
#[cfg(target_os = "linux")]
pub fn verify_peer_uid(stream: &UnixStream) -> Result<(), MuxError> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(MuxError::Security(format!(
            "SO_PEERCRED failed: {}",
            io::Error::last_os_error()
        )));
    }
    let euid = current_euid();
    if cred.uid != euid {
        return Err(MuxError::Security(format!(
            "rejected foreign peer uid {} (expected {euid})",
            cred.uid
        )));
    }
    Ok(())
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub fn verify_peer_uid(stream: &UnixStream) -> Result<(), MuxError> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if rc != 0 {
        return Err(MuxError::Security(format!(
            "getpeereid failed: {}",
            io::Error::last_os_error()
        )));
    }
    let euid = current_euid();
    if uid != euid {
        return Err(MuxError::Security(format!(
            "rejected foreign peer uid {uid} (expected {euid})"
        )));
    }
    Ok(())
}

/// Advisory `flock` guard held across socket bind and stale-socket cleanup.
pub struct SocketLockGuard {
    _file: File,
}

/// Advisory blocking `flock` guard for state files (such as `intents.json`).
pub struct FileLockGuard {
    _file: File,
}

/// Acquire an exclusive blocking advisory `flock` on `lock_path` (mode `0600`,
/// refusing symlinks and foreign owners). Ensures the parent directory exists
/// and passes `verify_secure_dir`.
pub fn acquire_file_lock(lock_path: &Path) -> Result<FileLockGuard, MuxError> {
    let parent = lock_path
        .parent()
        .ok_or_else(|| MuxError::Security("lock path has no parent directory".to_owned()))?;
    ensure_secure_dir(parent)?;
    let _ = check_not_symlink_target(lock_path)?;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)
        .map_err(|e| MuxError::Security(format!("open lockfile {}: {e}", lock_path.display())))?;

    let meta = file
        .metadata()
        .map_err(|e| MuxError::Security(format!("fstat lockfile {}: {e}", lock_path.display())))?;
    let euid = current_euid();
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(MuxError::Security(format!(
            "invalid lockfile owner or type at {}",
            lock_path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(MuxError::Security(format!(
            "lockfile {} has insecure mode {mode:04o} (expected 0600)",
            lock_path.display()
        )));
    }

    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(FileLockGuard { _file: file });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(MuxError::Io(format!(
            "flock {}: {err}",
            lock_path.display()
        )));
    }
}

fn lock_socket_sibling(socket_path: &Path) -> Result<SocketLockGuard, MuxError> {
    let file_name = socket_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wfg.sock");
    let lock_path = socket_path
        .parent()
        .ok_or_else(|| MuxError::Security("socket path has no parent directory".to_owned()))?
        .join(format!("{file_name}.lock"));

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|e| MuxError::Security(format!("open lockfile {}: {e}", lock_path.display())))?;

    let meta = file
        .metadata()
        .map_err(|e| MuxError::Security(format!("fstat lockfile {}: {e}", lock_path.display())))?;
    let euid = current_euid();
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(MuxError::Security(format!(
            "invalid lockfile owner or type at {}",
            lock_path.display()
        )));
    }

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Err(MuxError::AlreadyRunning(socket_path.display().to_string()));
        }
        return Err(MuxError::Io(format!(
            "flock {}: {err}",
            lock_path.display()
        )));
    }
    Ok(SocketLockGuard { _file: file })
}

/// Probe whether a live Local Multiplexer daemon is answering `Ping` at `path`.
pub fn ping_socket(path: &Path, timeout: Duration) -> Result<MuxResponse, MuxError> {
    if let Some(parent) = path.parent() {
        verify_secure_dir(parent)?;
    }
    verify_socket_file(path, true)?;
    let mut stream = UnixStream::connect(path)
        .map_err(|e| MuxError::IoKind(e.kind(), format!("connect {}: {e}", path.display())))?;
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

/// Prepare a socket path for binding under an exclusive advisory `flock`:
/// never `chmod`s `$XDG_RUNTIME_DIR`, refuses symlinks/non-sockets/foreign UIDs,
/// refuses to unlink a live or busy daemon, and unlinks only stale sockets
/// whose probe returned `ConnectionRefused` or `NotFound`.
pub fn prepare_bind_socket(path: &Path) -> Result<SocketLockGuard, MuxError> {
    let parent = path
        .parent()
        .ok_or_else(|| MuxError::Security("socket path has no parent directory".to_owned()))?;

    let is_xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .is_some_and(|dir| Path::new(&dir) == parent);

    if is_xdg_runtime {
        verify_secure_dir(parent)?;
    } else {
        ensure_secure_dir(parent)?;
    }

    let lock = lock_socket_sibling(path)?;

    if fs::symlink_metadata(path).is_ok() {
        verify_socket_file(path, false)?;
        match ping_socket(path, Duration::from_millis(250)) {
            Ok(MuxResponse::Pong { .. }) => {
                return Err(MuxError::AlreadyRunning(path.display().to_string()));
            }
            Err(MuxError::IoKind(
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound,
                _,
            )) => {
                fs::remove_file(path).map_err(|e| {
                    MuxError::Io(format!("remove stale socket {}: {e}", path.display()))
                })?;
            }
            Err(MuxError::Security(msg)) => return Err(MuxError::Security(msg)),
            _ => {
                // Busy daemon timed out or answered unexpectedly — refuse to unlink!
                return Err(MuxError::AlreadyRunning(path.display().to_string()));
            }
        }
    }
    Ok(lock)
}

/// Check that a target path is not a symlink (and neither is its parent directory),
/// returning `Ok(true)` if the file already exists as a regular file, `Ok(false)` if absent.
pub fn check_not_symlink_target(path: &Path) -> Result<bool, MuxError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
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
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MuxError::Io(format!("stat {}: {e}", path.display()))),
    }
}

/// Verify parent directory, open a regular file with `O_NOFOLLOW`, `fstat` the fd
/// for current effective UID and strict `0600` permissions, and return its contents.
pub fn read_secure_file_0600(path: &Path) -> Result<Vec<u8>, MuxError> {
    let parent = path
        .parent()
        .ok_or_else(|| MuxError::Security("file path has no parent directory".to_owned()))?;
    verify_secure_dir(parent)?;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                MuxError::NotFound(format!("file {} not found", path.display()))
            } else {
                MuxError::Security(format!("open {}: {e}", path.display()))
            }
        })?;

    let meta = file
        .metadata()
        .map_err(|e| MuxError::Security(format!("fstat {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(MuxError::Security(format!(
            "refusing non-regular file {}",
            path.display()
        )));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(MuxError::Security(format!(
            "file {} owned by uid {} (expected {euid})",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(MuxError::Security(format!(
            "file {} has insecure mode {mode:04o} (expected 0600)",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| MuxError::Io(format!("read {}: {e}", path.display())))?;
    Ok(buf)
}

/// Open a regular file with `O_NOFOLLOW` (refusing symlinks and non-regular files),
/// optionally verify it is owned by `current_euid()` and not group- or world-writable,
/// and read at most `max_bytes` bytes (returning `MuxError::Security` if larger).
pub fn read_regular_file_nofollow(
    path: &Path,
    max_bytes: usize,
    require_owner_and_non_writable: bool,
) -> Result<Vec<u8>, MuxError> {
    read_regular_file_checked(path, max_bytes, require_owner_and_non_writable, false)
}

/// Open a regular file with `O_NOFOLLOW`, verify it is owned by `current_euid()`
/// and has strict `0600` permissions (`mode & 0o077 == 0`), and read at most
/// `max_bytes` bytes (returning `MuxError::Security` if larger).
pub fn read_regular_file_0600_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, MuxError> {
    read_regular_file_checked(path, max_bytes, true, true)
}

fn read_regular_file_checked(
    path: &Path,
    max_bytes: usize,
    require_owner_and_non_writable: bool,
    require_strict_0600: bool,
) -> Result<Vec<u8>, MuxError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                MuxError::NotFound(format!("file {} not found", path.display()))
            } else {
                MuxError::Security(format!("open {}: {e}", path.display()))
            }
        })?;

    let meta = file
        .metadata()
        .map_err(|e| MuxError::Security(format!("fstat {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(MuxError::Security(format!(
            "refusing non-regular file {}",
            path.display()
        )));
    }
    if require_owner_and_non_writable || require_strict_0600 {
        let euid = current_euid();
        if meta.uid() != euid {
            return Err(MuxError::Security(format!(
                "file {} owned by uid {} (expected {euid})",
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if require_strict_0600 && mode & 0o077 != 0 {
            return Err(MuxError::Security(format!(
                "file {} has insecure mode {mode:04o} (expected 0600)",
                path.display()
            )));
        }
        if mode & 0o022 != 0 {
            return Err(MuxError::Security(format!(
                "file {} has insecure mode {mode:04o} (group/world writable)",
                path.display()
            )));
        }
    }
    if meta.len() > max_bytes as u64 {
        return Err(MuxError::Security(format!(
            "file {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }

    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| MuxError::Io(format!("read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(MuxError::Security(format!(
            "file {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

/// Append bytes to a non-symlink file opened with `O_CREAT | O_APPEND | O_WRONLY | O_NOFOLLOW`
/// and mode `0600`.
pub fn append_file_0600(path: &Path, data: &[u8]) -> Result<(), MuxError> {
    let _ = check_not_symlink_target(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .map_err(|e| MuxError::Io(format!("create directory {}: {e}", parent.display())))?;
    }
    let _ = check_not_symlink_target(path)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| MuxError::Security(format!("open inbox file {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| MuxError::Security(format!("fstat inbox file {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(MuxError::Security(format!(
            "refusing non-regular inbox file {}",
            path.display()
        )));
    }
    file.write_all(data)
        .map_err(|e| MuxError::Io(format!("write inbox file {}: {e}", path.display())))?;
    file.flush()
        .map_err(|e| MuxError::Io(format!("flush inbox file {}: {e}", path.display())))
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

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| MuxError::Io(format!("create temp file {}: {e}", tmp_path.display())))?;

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let guard = TempCleanup(tmp_path.clone());

    file.write_all(contents)
        .map_err(|e| MuxError::Io(format!("write temp file {}: {e}", tmp_path.display())))?;
    file.sync_all()
        .map_err(|e| MuxError::Io(format!("sync temp file {}: {e}", tmp_path.display())))?;
    drop(file);

    let _ = check_not_symlink_target(path)?;
    fs::rename(&tmp_path, path).map_err(|e| {
        MuxError::Io(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ))
    })?;

    std::mem::forget(guard);
    Ok(())
}

/// Verify an existing directory with `O_DIRECTORY | O_NOFOLLOW | O_RDONLY` is owned
/// by `current_euid()` and not world-writable (`mode & 0o002 == 0`), allowing
/// standard umask `0002` (`0775`) git working tree roots.
pub fn verify_user_owned_dir(dir: &Path) -> Result<(), MuxError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                MuxError::NotFound(format!("directory {} not found", dir.display()))
            } else {
                MuxError::Security(format!("open directory {}: {e}", dir.display()))
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| MuxError::Security(format!("fstat directory {}: {e}", dir.display())))?;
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
    if mode & 0o002 != 0 {
        return Err(MuxError::Security(format!(
            "directory {} has insecure mode {mode:04o} (world writable)",
            dir.display()
        )));
    }
    Ok(())
}

/// Atomically write `contents` to `path` with the given Unix permission mode inside
/// an existing user-owned, non-symlink, non-world-writable directory (such as a git
/// working tree root under umask `0002`). Refuses symlinks at both parent and target.
pub fn write_file_atomic_in_user_dir(
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<(), MuxError> {
    let parent = path
        .parent()
        .ok_or_else(|| MuxError::Security("target path has no parent directory".to_owned()))?;
    verify_user_owned_dir(parent)?;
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

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| MuxError::Io(format!("create temp file {}: {e}", tmp_path.display())))?;

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let guard = TempCleanup(tmp_path.clone());

    file.write_all(contents)
        .map_err(|e| MuxError::Io(format!("write temp file {}: {e}", tmp_path.display())))?;
    file.sync_all()
        .map_err(|e| MuxError::Io(format!("sync temp file {}: {e}", tmp_path.display())))?;
    drop(file);

    let _ = check_not_symlink_target(path)?;
    fs::rename(&tmp_path, path).map_err(|e| {
        MuxError::Io(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ))
    })?;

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

        let err = prepare_bind_socket(&link)
            .err()
            .expect("must reject symlink");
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
        assert_eq!(
            String::from_utf8(read_secure_file_0600(&creds).expect("secure read")).expect("utf8"),
            r#"{"ok":true}"#
        );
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

    #[test]
    fn refuses_symlink_inbox_file_and_writes_0600_regular_file() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let target = dir.path().join("real.jsonl");
        fs::write(&target, b"").expect("create");
        let link = dir.path().join("inbox.jsonl");
        symlink(&target, &link).expect("symlink");
        assert!(matches!(
            append_file_0600(&link, b"{}\n"),
            Err(MuxError::Security(_))
        ));

        let regular = dir.path().join("sub").join("inbox.jsonl");
        append_file_0600(&regular, b"{\"ok\":true}\n").expect("append");
        let meta = fs::symlink_metadata(&regular).expect("stat");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
}
