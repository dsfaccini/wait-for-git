use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wfg_proto::eval::{
    build_digest_batch, evaluate_wait_event, event_matches_watch, is_event_suppressed,
    matching_urgent_triggers,
};
use wfg_proto::parse::{MAX_TIMEOUT_SECS, format_cursor, parse_cursor};
use wfg_proto::{
    CiUntil, ExitCode, GatewayClientFrame, GatewayServerFrame, IssueEventMode, MAX_IPC_FRAME_BYTES,
    MuxRequest, MuxResponse, PrMode, SubscriptionSpec, Verdict, VerdictOutput, WaitSpec,
    WaitTarget, WfgEvent, WireInterest, WireWaitTarget, encode_ipc_frame, read_ipc_frame,
    write_ipc_frame,
};

use crate::MuxError;
use crate::security::{
    SocketLockGuard, install_shutdown_handlers, prepare_bind_socket, set_socket_permissions_0600,
    shutdown_requested, socket_identity, unlink_if_same_socket, verify_peer_uid, verify_secure_dir,
    verify_socket_file,
};
use crate::transport::{UpstreamConnection, UpstreamConnector, UpstreamError};

pub const DEFAULT_ROTATE_SECS: u64 = 3000;
pub const SILENT_PEER_DROP_SECS: u64 = 75;
pub const DEFAULT_DEDUP_CAPACITY: usize = 4096;
pub const DEFAULT_MAX_WAITERS: usize = 256;
pub const DEFAULT_MAX_BUFFERED_EVENTS: usize = 4096;
pub const DEFAULT_CLIENT_READ_TIMEOUT_SECS: u64 = 5;
const ROTATION_OVERLAP_MS: u64 = 150;
const MAX_CLIENT_WRITE_BUF_BYTES: usize = MAX_IPC_FRAME_BYTES * 8;
const MAX_ACCEPTS_PER_TICK: usize = 64;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const SHUTDOWN_DRAIN_DURATION: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct MuxConfig {
    pub rotate_after: Duration,
    pub silent_peer_drop: Duration,
    pub dedup_capacity: usize,
    pub heartbeat_interval: Duration,
    pub poll_interval: Duration,
    pub max_reconnect_attempts: u32,
    pub reconnect_backoff_base: Duration,
    pub reconnect_backoff_max: Duration,
    pub max_waiters: usize,
    pub max_buffered_events: usize,
    pub client_read_timeout: Duration,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            rotate_after: Duration::from_secs(DEFAULT_ROTATE_SECS),
            silent_peer_drop: Duration::from_secs(SILENT_PEER_DROP_SECS),
            dedup_capacity: DEFAULT_DEDUP_CAPACITY,
            heartbeat_interval: Duration::from_secs(25),
            poll_interval: Duration::from_millis(20),
            max_reconnect_attempts: 5,
            reconnect_backoff_base: Duration::from_millis(200),
            reconnect_backoff_max: Duration::from_secs(10),
            max_waiters: DEFAULT_MAX_WAITERS,
            max_buffered_events: DEFAULT_MAX_BUFFERED_EVENTS,
            client_read_timeout: Duration::from_secs(DEFAULT_CLIENT_READ_TIMEOUT_SECS),
        }
    }
}

enum OutboundItem {
    Response(MuxResponse),
    Close,
}

type OutboundQueue = Arc<Mutex<VecDeque<(u64, OutboundItem)>>>;

struct WakeupPipe {
    read_fd: OwnedFd,
    write_fd: OwnedFd,
}

impl WakeupPipe {
    #[cfg(target_os = "linux")]
    fn new() -> Result<Self, MuxError> {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
            return Err(MuxError::Io(format!(
                "pipe2: {}",
                io::Error::last_os_error()
            )));
        }
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        Ok(Self { read_fd, write_fd })
    }

    #[cfg(not(target_os = "linux"))]
    fn new() -> Result<Self, MuxError> {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(MuxError::Io(format!(
                "pipe: {}",
                io::Error::last_os_error()
            )));
        }
        // Wrap both ends immediately so any subsequent error closes both FDs via Drop.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        set_cloexec_and_nonblocking(read_fd.as_raw_fd())?;
        set_cloexec_and_nonblocking(write_fd.as_raw_fd())?;
        Ok(Self { read_fd, write_fd })
    }

    fn read_fd(&self) -> RawFd {
        self.read_fd.as_raw_fd()
    }

    fn notify(&self) {
        let byte: [u8; 1] = [1];
        loop {
            let rc = unsafe { libc::write(self.write_fd.as_raw_fd(), byte.as_ptr().cast(), 1) };
            if rc >= 0 {
                return;
            }
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock | io::ErrorKind::BrokenPipe => return,
                _ => return,
            }
        }
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let rc =
                unsafe { libc::read(self.read_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if rc > 0 {
                continue;
            }
            if rc == 0 {
                return;
            }
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return,
                _ => return,
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn set_cloexec_and_nonblocking(fd: RawFd) -> Result<(), MuxError> {
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(MuxError::Io(format!(
            "fcntl(F_GETFD): {}",
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(MuxError::Io(format!(
            "fcntl(F_SETFD): {}",
            io::Error::last_os_error()
        )));
    }
    let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl_flags < 0 {
        return Err(MuxError::Io(format!(
            "fcntl(F_GETFL): {}",
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0 {
        return Err(MuxError::Io(format!(
            "fcntl(F_SETFL): {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

enum ReplyChannel {
    Direct(Sender<MuxResponse>),
    Daemon {
        client_id: u64,
        queue: OutboundQueue,
        wakeup: Arc<WakeupPipe>,
    },
}

impl ReplyChannel {
    fn send(&self, resp: MuxResponse) {
        match self {
            Self::Direct(tx) => {
                let _ = tx.send(resp);
            }
            Self::Daemon {
                client_id,
                queue,
                wakeup,
            } => {
                {
                    let mut guard = queue.lock().unwrap_or_else(|e| e.into_inner());
                    guard.push_back((*client_id, OutboundItem::Response(resp)));
                }
                wakeup.notify();
            }
        }
    }
}

impl Drop for ReplyChannel {
    fn drop(&mut self) {
        if let Self::Daemon {
            client_id,
            queue,
            wakeup,
        } = self
        {
            {
                let mut guard = queue.lock().unwrap_or_else(|e| e.into_inner());
                guard.push_back((*client_id, OutboundItem::Close));
            }
            wakeup.notify();
        }
    }
}

/// Bounded FIFO deduplication set preventing duplicate `deliveryId` dispatch
/// across make-before-break connection rotations without unbounded memory growth.
pub struct BoundedDedup {
    capacity: usize,
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl BoundedDedup {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    /// Returns `true` if `id` was newly inserted, `false` if already seen.
    pub fn insert(&mut self, id: &str) -> bool {
        if self.set.contains(id) {
            return false;
        }
        if self.order.len() >= self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.set.remove(&evicted);
        }
        let owned = id.to_owned();
        self.order.push_back(owned.clone());
        self.set.insert(owned);
        true
    }
}

struct WaiterState {
    id: String,
    subscription: SubscriptionSpec,
    batch_start_cursor: Option<String>,
    latest_seq: Option<u64>,
    dedup: BoundedDedup,
    tx: ReplyChannel,
    deadline: Option<Instant>,
    settle_duration: Option<Duration>,
    window_duration: Option<Duration>,
    window_deadline: Option<Instant>,
    last_match_at: Option<Instant>,
    collected_events: Vec<WfgEvent>,
    window_start_iso: String,
    urgent: bool,
    urgent_triggers: Vec<String>,
    suppressed_count: u64,
    streaming: bool,
}

impl WaiterState {
    fn is_watch(&self) -> bool {
        matches!(self.subscription, SubscriptionSpec::Watch(_))
    }

    fn current_cursor(&self) -> Option<String> {
        self.latest_seq
            .map(format_cursor)
            .or_else(|| self.batch_start_cursor.clone())
    }

    fn advance_cursor(&mut self, seq: u64) {
        let should_advance = match self.latest_seq {
            Some(prev) => seq > prev,
            None => true,
        };
        if should_advance {
            self.latest_seq = Some(seq);
        }
    }

    fn target_label(&self) -> String {
        match &self.subscription {
            SubscriptionSpec::Wait(w) => w.target_label(),
            SubscriptionSpec::Watch(_) => "watch".to_owned(),
        }
    }

    fn flush_collected_events(&mut self) -> Option<MuxResponse> {
        if self.collected_events.is_empty() {
            return None;
        }
        let events = std::mem::take(&mut self.collected_events);
        let urgent_triggers = std::mem::take(&mut self.urgent_triggers);
        let suppressed_count = self.suppressed_count;
        self.suppressed_count = 0;
        let now_iso = current_rfc3339_secs();
        let start_cursor = self.batch_start_cursor.clone();
        let mut batch = build_digest_batch(
            self.subscription.repo(),
            start_cursor,
            &self.window_start_iso,
            &now_iso,
            events,
            self.urgent,
            suppressed_count,
        );
        batch.urgent_triggers = urgent_triggers;
        self.batch_start_cursor = Some(batch.window_end_cursor.clone());
        self.window_start_iso = now_iso;
        self.urgent = false;
        self.last_match_at = None;
        if let Some(win) = self.window_duration {
            self.window_deadline = Instant::now().checked_add(win);
        }
        Some(MuxResponse::Digest(Box::new(batch)))
    }
}

enum EngineCommand {
    Subscribe {
        waiter_id: String,
        subscription: SubscriptionSpec,
        since: Option<String>,
        reply: ReplyChannel,
    },
    Unsubscribe {
        waiter_id: String,
    },
    Status {
        reply: ReplyChannel,
    },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxStats {
    pub uptime_secs: u64,
    pub active_waiters: usize,
    pub primary_connected: bool,
    pub rotation_count: u64,
    pub reconnect_count: u64,
}

fn repo_owner(repo: &str) -> String {
    repo.split_once('/')
        .map(|(owner, _)| owner)
        .unwrap_or(repo)
        .to_ascii_lowercase()
}

#[derive(Default)]
struct OwnerPrimary {
    conn: Option<Box<dyn UpstreamConnection>>,
    opened_at: Option<Instant>,
    last_activity: Option<Instant>,
    last_heartbeat_at: Option<Instant>,
    next_reconnect_at: Option<Instant>,
    next_rotate_retry_at: Option<Instant>,
    consecutive_connect_failures: u32,
    reconnect_count: u64,
}

impl OwnerPrimary {
    fn drop_conn(&mut self) {
        if let Some(mut old) = self.conn.take() {
            old.close();
        }
        self.opened_at = None;
        self.last_activity = None;
        self.last_heartbeat_at = None;
    }
}

struct MuxEngine {
    config: MuxConfig,
    connector: Arc<dyn UpstreamConnector>,
    started_at: Instant,
    primaries: BTreeMap<String, OwnerPrimary>,
    rotation_count: u64,
    reconnect_count: u64,
    waiters: Vec<WaiterState>,
    socket_path: String,
}

impl MuxEngine {
    fn new(config: MuxConfig, connector: Arc<dyn UpstreamConnector>, socket_path: String) -> Self {
        Self {
            config,
            connector,
            started_at: Instant::now(),
            primaries: BTreeMap::new(),
            rotation_count: 0,
            reconnect_count: 0,
            waiters: Vec::new(),
            socket_path,
        }
    }

    fn stats(&self) -> MuxStats {
        MuxStats {
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_waiters: self.waiters.len(),
            primary_connected: self.primaries.values().any(|p| p.conn.is_some()),
            rotation_count: self.rotation_count,
            reconnect_count: self.reconnect_count,
        }
    }

    fn active_owners(&self) -> Vec<String> {
        let owners: BTreeSet<String> = self
            .waiters
            .iter()
            .map(|w| repo_owner(w.subscription.repo()))
            .collect();
        owners.into_iter().collect()
    }

    fn has_waiters_for_owner(&self, owner: &str) -> bool {
        self.waiters
            .iter()
            .any(|w| repo_owner(w.subscription.repo()) == owner)
    }

    fn interest_entries_for_owner(&self, owner: &str) -> Vec<WireInterest> {
        self.waiters
            .iter()
            .filter(|w| repo_owner(w.subscription.repo()) == owner)
            .map(build_wire_interest)
            .collect()
    }

    fn backoff_delay(&self, attempts: u32) -> Duration {
        let shift = attempts.saturating_sub(1).min(10);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.config
            .reconnect_backoff_base
            .saturating_mul(mult)
            .min(self.config.reconnect_backoff_max)
    }

    fn add_waiter(
        &mut self,
        id: String,
        subscription: SubscriptionSpec,
        since: Option<String>,
        tx: ReplyChannel,
    ) {
        if self.waiters.len() >= self.config.max_waiters {
            tx.send(MuxResponse::Error {
                code: ExitCode::Unavailable.as_u8(),
                message: "multiplexer reached maximum concurrent waiter limit".to_owned(),
            });
            return;
        }
        if let Some(secs) = subscription.timeout_secs()
            && (secs == 0 || secs > MAX_TIMEOUT_SECS)
        {
            tx.send(MuxResponse::Error {
                code: ExitCode::UsageError.as_u8(),
                message: format!(
                    "timeout {secs}s out of range (expected 1s..={MAX_TIMEOUT_SECS}s)"
                ),
            });
            return;
        }

        let owner = repo_owner(subscription.repo());
        let initial_cursor = since.or_else(|| subscription.since().map(str::to_owned));
        let latest_seq = initial_cursor.as_deref().and_then(|c| parse_cursor(c).ok());
        let now = Instant::now();
        let deadline = subscription
            .timeout_secs()
            .and_then(|secs| now.checked_add(Duration::from_secs(secs)));
        let (settle_duration, window_duration, window_deadline, streaming) = match &subscription {
            SubscriptionSpec::Watch(w) if w.realtime => (
                Some(Duration::from_secs(w.settle_secs)),
                None,
                None,
                !w.exit_on_batch,
            ),
            SubscriptionSpec::Watch(w) => {
                let win = Duration::from_secs(w.window_secs.max(1));
                (None, Some(win), now.checked_add(win), !w.exit_on_batch)
            }
            SubscriptionSpec::Wait(_) => (None, None, None, false),
        };

        self.waiters.push(WaiterState {
            id,
            subscription,
            batch_start_cursor: initial_cursor,
            latest_seq,
            dedup: BoundedDedup::new(self.config.dedup_capacity),
            tx,
            deadline,
            settle_duration,
            window_duration,
            window_deadline,
            last_match_at: None,
            collected_events: Vec::new(),
            window_start_iso: current_rfc3339_secs(),
            urgent: false,
            urgent_triggers: Vec::new(),
            suppressed_count: 0,
            streaming,
        });

        self.sync_interests_for_owner(&owner);
    }

    fn remove_waiter(&mut self, waiter_id: &str) {
        let mut affected = BTreeSet::new();
        self.waiters.retain(|w| {
            if w.id == waiter_id {
                affected.insert(repo_owner(w.subscription.repo()));
                false
            } else {
                true
            }
        });
        self.sync_affected_owners(affected);
    }

    fn sync_affected_owners(&mut self, owners: BTreeSet<String>) {
        for owner in owners {
            self.sync_interests_for_owner(&owner);
        }
    }

    fn sync_interests_for_owner(&mut self, owner: &str) {
        if !self.has_waiters_for_owner(owner) {
            if let Some(mut primary) = self.primaries.remove(owner) {
                primary.drop_conn();
            }
            return;
        }
        let entries = self.interest_entries_for_owner(owner);
        let send_failed = if let Some(primary) = self.primaries.get_mut(owner)
            && let Some(conn) = &mut primary.conn
        {
            conn.send_frame(&GatewayClientFrame::SyncInterests { interests: entries })
                .is_err()
        } else {
            false
        };
        if send_failed && let Some(primary) = self.primaries.get_mut(owner) {
            primary.drop_conn();
        }
    }

    fn drop_all_primaries(&mut self) {
        for mut primary in std::mem::take(&mut self.primaries).into_values() {
            primary.drop_conn();
        }
    }

    fn min_waiter_remaining_for_owner(&self, owner: &str) -> Duration {
        let now = Instant::now();
        self.waiters
            .iter()
            .filter(|w| repo_owner(w.subscription.repo()) == owner)
            .filter_map(|w| w.deadline.map(|dl| dl.saturating_duration_since(now)))
            .min()
            .unwrap_or(Duration::from_secs(10))
    }

    fn ensure_primary_for_owner(&mut self, owner: &str) -> Result<(), UpstreamError> {
        if !self.has_waiters_for_owner(owner) {
            return Ok(());
        }
        if let Some(primary) = self.primaries.get(owner) {
            if primary.conn.is_some() {
                return Ok(());
            }
            if let Some(retry_at) = primary.next_reconnect_at
                && Instant::now() < retry_at
            {
                return Ok(());
            }
        }
        let timeout = self
            .min_waiter_remaining_for_owner(owner)
            .min(Duration::from_secs(10));
        let mut conn = match self.connector.connect_for_owner(Some(owner), timeout) {
            Ok(c) => c,
            Err(err) => {
                let attempts = {
                    let primary = self.primaries.entry(owner.to_owned()).or_default();
                    primary.consecutive_connect_failures =
                        primary.consecutive_connect_failures.saturating_add(1);
                    primary.consecutive_connect_failures
                };
                let delay = self.backoff_delay(attempts);
                self.primaries
                    .entry(owner.to_owned())
                    .or_default()
                    .next_reconnect_at = Instant::now().checked_add(delay);
                return Err(err);
            }
        };
        let entries = self.interest_entries_for_owner(owner);
        if let Err(err) = conn.send_frame(&GatewayClientFrame::SyncInterests { interests: entries })
        {
            conn.close();
            let attempts = {
                let primary = self.primaries.entry(owner.to_owned()).or_default();
                primary.consecutive_connect_failures =
                    primary.consecutive_connect_failures.saturating_add(1);
                primary.consecutive_connect_failures
            };
            let delay = self.backoff_delay(attempts);
            self.primaries
                .entry(owner.to_owned())
                .or_default()
                .next_reconnect_at = Instant::now().checked_add(delay);
            return Err(err);
        }
        let now = Instant::now();
        let primary = self.primaries.entry(owner.to_owned()).or_default();
        primary.conn = Some(conn);
        primary.opened_at = Some(now);
        primary.last_activity = Some(now);
        primary.last_heartbeat_at = Some(now);
        primary.next_reconnect_at = None;
        primary.next_rotate_retry_at = None;
        primary.consecutive_connect_failures = 0;
        primary.reconnect_count = 0;
        Ok(())
    }

    /// Perform make-before-break rotation for a single owner shard: open replacement,
    /// sync that owner's interests, drain trailing frames from old primary within a
    /// bounded overlap window (deduping `deliveryId`), re-sync if waiters changed during
    /// drain, promote replacement, and close old primary cleanly.
    ///
    /// On failure, the still-healthy owner primary is left intact!
    fn rotate_make_before_break_for_owner(&mut self, owner: &str) -> Result<(), UpstreamError> {
        let timeout = self
            .min_waiter_remaining_for_owner(owner)
            .min(Duration::from_secs(10));
        let mut replacement = self.connector.connect_for_owner(Some(owner), timeout)?;
        let entries = self.interest_entries_for_owner(owner);
        let before_ids: BTreeSet<String> = self
            .waiters
            .iter()
            .filter(|w| repo_owner(w.subscription.repo()) == owner)
            .map(|w| w.id.clone())
            .collect();
        if let Err(err) =
            replacement.send_frame(&GatewayClientFrame::SyncInterests { interests: entries })
        {
            replacement.close();
            return Err(err);
        }

        let old_conn = self.primaries.get_mut(owner).and_then(|p| {
            let taken = p.conn.take();
            p.opened_at = None;
            p.last_activity = None;
            p.last_heartbeat_at = None;
            taken
        });
        if let Some(mut old) = old_conn {
            let drain_deadline = Instant::now() + Duration::from_millis(ROTATION_OVERLAP_MS);
            while Instant::now() < drain_deadline {
                let left = drain_deadline.saturating_duration_since(Instant::now());
                match old.recv_frame(left.min(Duration::from_millis(10))) {
                    Ok(Some(frame)) => {
                        let _ = self.handle_server_frame_for_owner(owner, frame);
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            old.close();
        }

        if !self.has_waiters_for_owner(owner) {
            replacement.close();
            if let Some(mut primary) = self.primaries.remove(owner) {
                primary.drop_conn();
            }
            return Ok(());
        }

        let after_ids: BTreeSet<String> = self
            .waiters
            .iter()
            .filter(|w| repo_owner(w.subscription.repo()) == owner)
            .map(|w| w.id.clone())
            .collect();
        if after_ids != before_ids {
            let updated_entries = self.interest_entries_for_owner(owner);
            if let Err(err) = replacement.send_frame(&GatewayClientFrame::SyncInterests {
                interests: updated_entries,
            }) {
                replacement.close();
                return Err(err);
            }
        }

        let now = Instant::now();
        let primary = self.primaries.entry(owner.to_owned()).or_default();
        primary.conn = Some(replacement);
        primary.opened_at = Some(now);
        primary.last_activity = Some(now);
        primary.last_heartbeat_at = Some(now);
        primary.next_rotate_retry_at = None;
        self.rotation_count += 1;
        Ok(())
    }

    fn handle_disconnect_for_owner(&mut self, owner: &str, err: &UpstreamError) {
        let consecutive_failures = if let Some(primary) = self.primaries.get_mut(owner) {
            primary.drop_conn();
            primary.consecutive_connect_failures
        } else {
            0
        };

        let mut keep = Vec::new();
        let fatal_no_retry = matches!(err, UpstreamError::AuthFailed(_))
            || consecutive_failures >= self.config.max_reconnect_attempts;

        for mut waiter in self.waiters.drain(..) {
            if repo_owner(waiter.subscription.repo()) != owner {
                keep.push(waiter);
                continue;
            }
            if !waiter.collected_events.is_empty() {
                if let Some(resp) = waiter.flush_collected_events() {
                    waiter.tx.send(resp);
                }
                if waiter.streaming && !fatal_no_retry {
                    keep.push(waiter);
                }
                continue;
            }
            if fatal_no_retry {
                let target = waiter.target_label();
                let out = VerdictOutput::simple(
                    Verdict::Unavailable,
                    waiter.subscription.repo(),
                    target,
                    Some(err.to_string()),
                );
                waiter.tx.send(MuxResponse::Verdict(Box::new(out)));
            } else {
                keep.push(waiter);
            }
        }
        self.waiters = keep;
        if self.has_waiters_for_owner(owner) {
            self.reconnect_count += 1;
            let (needs_retry, attempts) = {
                let primary = self.primaries.entry(owner.to_owned()).or_default();
                primary.reconnect_count += 1;
                let attempts = if primary.consecutive_connect_failures > 0 {
                    primary.consecutive_connect_failures
                } else {
                    primary.reconnect_count.min(10) as u32
                };
                (primary.next_reconnect_at.is_none(), attempts)
            };
            if needs_retry {
                let delay = self.backoff_delay(attempts);
                self.primaries
                    .entry(owner.to_owned())
                    .or_default()
                    .next_reconnect_at = Instant::now().checked_add(delay);
            }
        } else if let Some(mut primary) = self.primaries.remove(owner) {
            primary.drop_conn();
        }
    }

    /// Returns `true` if the server asked us to rotate (`Rotate` frame / close code 4001).
    fn handle_server_frame_for_owner(&mut self, owner: &str, frame: GatewayServerFrame) -> bool {
        if let Some(primary) = self.primaries.get_mut(owner) {
            primary.last_activity = Some(Instant::now());
        }
        match frame {
            GatewayServerFrame::Armed { latest_cursor, .. } => {
                if let Ok(seq) = parse_cursor(&latest_cursor) {
                    for waiter in &mut self.waiters {
                        if repo_owner(waiter.subscription.repo()) == owner
                            && waiter.latest_seq.is_none()
                            && waiter.batch_start_cursor.is_none()
                        {
                            waiter.latest_seq = Some(seq);
                        }
                    }
                }
                false
            }
            GatewayServerFrame::HeartbeatAck { .. } | GatewayServerFrame::Pong => false,
            GatewayServerFrame::Rotate { .. } => true,
            GatewayServerFrame::Error {
                interest_id,
                code,
                message,
            } => {
                let before = self.waiters.len();
                let mut keep = Vec::new();
                for mut waiter in self.waiters.drain(..) {
                    if repo_owner(waiter.subscription.repo()) != owner {
                        keep.push(waiter);
                        continue;
                    }
                    let targeted = interest_id.as_deref().is_none_or(|id| id == waiter.id);
                    if targeted {
                        if !waiter.collected_events.is_empty()
                            && let Some(resp) = waiter.flush_collected_events()
                        {
                            waiter.tx.send(resp);
                        } else {
                            waiter.tx.send(MuxResponse::Error {
                                code: code.as_u8(),
                                message: message.clone(),
                            });
                        }
                    } else {
                        keep.push(waiter);
                    }
                }
                self.waiters = keep;
                if self.waiters.len() != before {
                    self.sync_interests_for_owner(owner);
                }
                false
            }
            GatewayServerFrame::Verdict {
                interest_id,
                verdict,
                ..
            } => {
                let before = self.waiters.len();
                let mut keep = Vec::new();
                for waiter in self.waiters.drain(..) {
                    if repo_owner(waiter.subscription.repo()) != owner {
                        keep.push(waiter);
                        continue;
                    }
                    let matches = match interest_id.as_deref() {
                        Some(id) => id == waiter.id,
                        None => {
                            waiter
                                .subscription
                                .repo()
                                .eq_ignore_ascii_case(&verdict.repo)
                                && waiter.target_label() == verdict.target
                        }
                    };
                    if matches {
                        waiter.tx.send(MuxResponse::Verdict(verdict.clone()));
                    } else {
                        keep.push(waiter);
                    }
                }
                self.waiters = keep;
                if self.waiters.len() != before {
                    self.sync_interests_for_owner(owner);
                }
                false
            }
            GatewayServerFrame::Digest {
                interest_id,
                digest,
                ..
            } => {
                let before = self.waiters.len();
                let mut keep = Vec::new();
                for mut waiter in self.waiters.drain(..) {
                    if repo_owner(waiter.subscription.repo()) != owner {
                        keep.push(waiter);
                        continue;
                    }
                    let matches = waiter.is_watch()
                        && match interest_id.as_deref() {
                            Some(id) => id == waiter.id,
                            None => waiter
                                .subscription
                                .repo()
                                .eq_ignore_ascii_case(&digest.repo),
                        };
                    if matches {
                        if let Ok(seq) = parse_cursor(&digest.window_end_cursor) {
                            waiter.advance_cursor(seq);
                        }
                        waiter.batch_start_cursor = Some(digest.window_end_cursor.clone());
                        let out_digest = if waiter.suppressed_count > 0 {
                            let mut batch = (*digest).clone();
                            batch.dropped_count =
                                batch.dropped_count.saturating_add(waiter.suppressed_count);
                            waiter.suppressed_count = 0;
                            Box::new(batch)
                        } else {
                            digest.clone()
                        };
                        waiter.tx.send(MuxResponse::Digest(out_digest));
                        if waiter.streaming {
                            keep.push(waiter);
                        }
                    } else {
                        keep.push(waiter);
                    }
                }
                self.waiters = keep;
                if self.waiters.len() != before {
                    self.sync_interests_for_owner(owner);
                }
                false
            }
            GatewayServerFrame::Event {
                interest_id,
                event,
                suppressed_count,
                ..
            } => {
                let evt = *event;
                let before = self.waiters.len();
                let mut keep = Vec::new();
                for mut waiter in self.waiters.drain(..) {
                    if repo_owner(waiter.subscription.repo()) != owner {
                        keep.push(waiter);
                        continue;
                    }
                    if let Some(ref target_id) = interest_id
                        && target_id != &waiter.id
                    {
                        keep.push(waiter);
                        continue;
                    }
                    // Isolate repos BEFORE touching dedup set or sequence cursor.
                    if !evt.repo.eq_ignore_ascii_case(waiter.subscription.repo()) {
                        keep.push(waiter);
                        continue;
                    }
                    if !waiter.dedup.insert(&evt.delivery_id) {
                        keep.push(waiter);
                        continue;
                    }
                    waiter.advance_cursor(evt.seq);

                    match &waiter.subscription {
                        SubscriptionSpec::Wait(spec) => {
                            if let Some(verdict) = evaluate_wait_event(spec, &evt) {
                                waiter.tx.send(MuxResponse::Verdict(Box::new(verdict)));
                            } else {
                                keep.push(waiter);
                            }
                        }
                        SubscriptionSpec::Watch(spec) => {
                            if let Some(extra) = suppressed_count {
                                waiter.suppressed_count =
                                    waiter.suppressed_count.saturating_add(extra);
                            }
                            if !event_matches_watch(spec, &evt) {
                                if is_event_suppressed(spec, &evt) {
                                    waiter.suppressed_count =
                                        waiter.suppressed_count.saturating_add(1);
                                }
                                keep.push(waiter);
                                continue;
                            }
                            let triggers = matching_urgent_triggers(spec, &evt);
                            let urgent = !triggers.is_empty();
                            if urgent {
                                waiter.urgent = true;
                                for trig in triggers {
                                    if !waiter.urgent_triggers.iter().any(|t| t == &trig) {
                                        waiter.urgent_triggers.push(trig);
                                    }
                                }
                            }
                            if waiter.collected_events.len() < self.config.max_buffered_events {
                                waiter.collected_events.push(evt.clone());
                            } else {
                                waiter.suppressed_count = waiter.suppressed_count.saturating_add(1);
                            }
                            waiter.last_match_at = Some(Instant::now());

                            let immediate = urgent
                                || waiter.settle_duration.is_some_and(|d| d == Duration::ZERO);
                            if immediate {
                                if let Some(resp) = waiter.flush_collected_events() {
                                    waiter.tx.send(resp);
                                }
                                if waiter.streaming {
                                    keep.push(waiter);
                                }
                            } else {
                                keep.push(waiter);
                            }
                        }
                    }
                }
                self.waiters = keep;
                if self.waiters.len() != before {
                    self.sync_interests_for_owner(owner);
                }
                false
            }
        }
    }

    fn tick_timers(&mut self) {
        let now = Instant::now();
        let mut affected = BTreeSet::new();
        let mut keep = Vec::new();
        for mut waiter in self.waiters.drain(..) {
            let owner = repo_owner(waiter.subscription.repo());
            // Real-time settle timer expiration.
            if let (Some(settle), Some(last_match)) = (waiter.settle_duration, waiter.last_match_at)
                && !waiter.collected_events.is_empty()
                && now.duration_since(last_match) >= settle
            {
                if let Some(resp) = waiter.flush_collected_events() {
                    waiter.tx.send(resp);
                }
                if waiter.streaming {
                    keep.push(waiter);
                } else {
                    affected.insert(owner);
                }
                continue;
            }

            // Digest window timer expiration for non-realtime watch.
            if let Some(win_dl) = waiter.window_deadline
                && now >= win_dl
            {
                if !waiter.collected_events.is_empty() {
                    if let Some(resp) = waiter.flush_collected_events() {
                        waiter.tx.send(resp);
                    }
                    if waiter.streaming {
                        keep.push(waiter);
                    } else {
                        affected.insert(owner);
                    }
                    continue;
                } else if let Some(win) = waiter.window_duration {
                    waiter.window_deadline = now.checked_add(win);
                }
            }

            // Waiter timeout deadline.
            if let Some(deadline) = waiter.deadline
                && now >= deadline
            {
                if !waiter.collected_events.is_empty() {
                    if let Some(resp) = waiter.flush_collected_events() {
                        waiter.tx.send(resp);
                    }
                } else {
                    let target = waiter.target_label();
                    let out = VerdictOutput::simple(
                        Verdict::Timeout,
                        waiter.subscription.repo(),
                        target,
                        Some("deadline reached".to_owned()),
                    );
                    waiter.tx.send(MuxResponse::Verdict(Box::new(out)));
                }
                affected.insert(owner);
                continue;
            }

            keep.push(waiter);
        }
        self.waiters = keep;
        self.sync_affected_owners(affected);

        let owners = self.active_owners();
        for owner in owners {
            // Silent peer detection.
            let silent = self.primaries.get(&owner).is_some_and(|p| {
                p.conn.is_some()
                    && p.last_activity.is_some_and(|last| {
                        now.duration_since(last) >= self.config.silent_peer_drop
                    })
            });
            if silent {
                self.handle_disconnect_for_owner(
                    &owner,
                    &UpstreamError::Disconnected("silent upstream peer timeout".to_owned()),
                );
            }

            if !self.has_waiters_for_owner(&owner) {
                continue;
            }

            // Make-before-break scheduled rotation (keep healthy primary alive on failure!).
            let should_rotate = self.primaries.get(&owner).is_some_and(|p| {
                p.conn.is_some()
                    && p.next_rotate_retry_at
                        .is_none_or(|retry_at| now >= retry_at)
                    && p.opened_at.is_some_and(|opened| {
                        now.duration_since(opened) >= self.config.rotate_after
                    })
            });
            if should_rotate && self.rotate_make_before_break_for_owner(&owner).is_err() {
                let delay = self.backoff_delay(1);
                if let Some(primary) = self.primaries.get_mut(&owner) {
                    primary.next_rotate_retry_at = now.checked_add(delay);
                }
            }

            // Periodic heartbeat.
            let hb_due = self.primaries.get(&owner).is_some_and(|p| {
                p.conn.is_some()
                    && p.last_heartbeat_at.is_some_and(|last| {
                        now.duration_since(last) >= self.config.heartbeat_interval
                    })
            });
            if hb_due {
                let ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let send_ok = if let Some(primary) = self.primaries.get_mut(&owner)
                    && let Some(conn) = &mut primary.conn
                {
                    if conn
                        .send_frame(&GatewayClientFrame::Heartbeat { client_time_ms: ms })
                        .is_ok()
                    {
                        primary.last_heartbeat_at = Some(now);
                        true
                    } else {
                        false
                    }
                } else {
                    true
                };
                if !send_ok {
                    self.handle_disconnect_for_owner(
                        &owner,
                        &UpstreamError::Disconnected("heartbeat send failed".to_owned()),
                    );
                }
            }
        }
    }

    fn step_io(&mut self) {
        let owners = self.active_owners();
        if owners.is_empty() {
            return;
        }
        let per_owner_poll = if owners.len() == 1 {
            self.config.poll_interval
        } else {
            (self.config.poll_interval / (owners.len() as u32)).max(Duration::from_millis(1))
        };

        let mut did_io = false;
        for owner in owners {
            let was_disconnected = self.primaries.get(&owner).is_none_or(|p| p.conn.is_none());
            if let Err(err) = self.ensure_primary_for_owner(&owner) {
                did_io = true;
                self.handle_disconnect_for_owner(&owner, &err);
                continue;
            }
            if was_disconnected && self.primaries.get(&owner).is_some_and(|p| p.conn.is_some()) {
                did_io = true;
            }
            let poll_res = if let Some(primary) = self.primaries.get_mut(&owner)
                && let Some(conn) = &mut primary.conn
            {
                did_io = true;
                conn.recv_frame(per_owner_poll)
            } else {
                continue;
            };
            match poll_res {
                Ok(Some(frame)) => {
                    let should_rotate = self.handle_server_frame_for_owner(&owner, frame);
                    if should_rotate
                        && self.has_waiters_for_owner(&owner)
                        && let Err(err) = self.rotate_make_before_break_for_owner(&owner)
                    {
                        self.handle_disconnect_for_owner(&owner, &err);
                        continue;
                    }
                    // Bounded burst drain of up to 3 extra ready frames per owner.
                    if !should_rotate && self.has_waiters_for_owner(&owner) {
                        for _ in 0..3 {
                            let next_res = if let Some(primary) = self.primaries.get_mut(&owner)
                                && let Some(conn) = &mut primary.conn
                            {
                                conn.recv_frame(Duration::from_millis(1))
                            } else {
                                break;
                            };
                            match next_res {
                                Ok(Some(extra)) => {
                                    let rot = self.handle_server_frame_for_owner(&owner, extra);
                                    if rot && self.has_waiters_for_owner(&owner) {
                                        if let Err(err) =
                                            self.rotate_make_before_break_for_owner(&owner)
                                        {
                                            self.handle_disconnect_for_owner(&owner, &err);
                                        }
                                        break;
                                    }
                                    if !self.has_waiters_for_owner(&owner) {
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    self.handle_disconnect_for_owner(&owner, &err);
                                    break;
                                }
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    self.handle_disconnect_for_owner(&owner, &err);
                }
            }
        }

        if !did_io && !self.waiters.is_empty() {
            let now = Instant::now();
            let next_retry = self
                .primaries
                .values()
                .filter_map(|p| {
                    p.next_reconnect_at
                        .map(|t| t.saturating_duration_since(now))
                })
                .min();
            let next_deadline = self
                .waiters
                .iter()
                .filter_map(|w| w.deadline.map(|t| t.saturating_duration_since(now)))
                .min();
            let mut sleep_dur = self.config.poll_interval;
            if let Some(d) = next_retry {
                sleep_dur = sleep_dur.min(d);
            }
            if let Some(d) = next_deadline {
                sleep_dur = sleep_dur.min(d);
            }
            if !sleep_dur.is_zero() {
                thread::sleep(sleep_dur);
            }
        }
    }

    fn shutdown(&mut self) {
        self.drop_all_primaries();
        for mut waiter in self.waiters.drain(..) {
            if !waiter.collected_events.is_empty() {
                if let Some(resp) = waiter.flush_collected_events() {
                    waiter.tx.send(resp);
                }
            } else {
                waiter.tx.send(MuxResponse::ShuttingDown);
            }
        }
    }
}

/// Run a single subscription directly in-process without a Local Multiplexer daemon.
/// Calls `on_response` for each emitted response (`Digest` batches during `--stream`,
/// or the single terminal `Verdict`/`Digest`/`Error`).
pub fn run_direct_subscription_with_callback<F: FnMut(MuxResponse)>(
    subscription: SubscriptionSpec,
    since: Option<String>,
    connector: Arc<dyn UpstreamConnector>,
    config: MuxConfig,
    mut on_response: F,
) -> Option<ExitCode> {
    let shutdown = install_shutdown_handlers();
    let mut engine = MuxEngine::new(config, connector, "direct".to_owned());
    let (tx, rx) = mpsc::channel();
    static NEXT_DIRECT_WAITER_ID: AtomicU64 = AtomicU64::new(1);
    let waiter_id = format!(
        "direct-{}-{}",
        std::process::id(),
        NEXT_DIRECT_WAITER_ID.fetch_add(1, Ordering::Relaxed)
    );
    engine.add_waiter(waiter_id, subscription, since, ReplyChannel::Direct(tx));

    let mut last_exit: Option<ExitCode> = None;

    while !engine.waiters.is_empty() {
        if shutdown.load(Ordering::SeqCst) || shutdown_requested() {
            engine.shutdown();
            break;
        }
        engine.step_io();
        engine.tick_timers();
        while let Ok(resp) = rx.try_recv() {
            let code = response_exit_code(&resp);
            let terminal = !matches!(resp, MuxResponse::Digest(_)) || engine.waiters.is_empty();
            last_exit = Some(code);
            on_response(resp);
            if terminal && engine.waiters.is_empty() {
                engine.shutdown();
                return last_exit;
            }
        }
    }

    while let Ok(resp) = rx.try_recv() {
        last_exit = Some(response_exit_code(&resp));
        on_response(resp);
    }
    last_exit
}

/// Run a single one-shot subscription directly in-process without a Local Multiplexer daemon.
pub fn run_direct_subscription(
    subscription: SubscriptionSpec,
    since: Option<String>,
    connector: Arc<dyn UpstreamConnector>,
    config: MuxConfig,
) -> MuxResponse {
    let mut last = None;
    let _ = run_direct_subscription_with_callback(subscription, since, connector, config, |resp| {
        last = Some(resp);
    });
    last.unwrap_or_else(|| MuxResponse::Error {
        code: ExitCode::Unavailable.as_u8(),
        message: "wait terminated without verdict".to_owned(),
    })
}

fn response_exit_code(resp: &MuxResponse) -> ExitCode {
    match resp {
        MuxResponse::Verdict(v) => ExitCode::try_from(v.exit_code).unwrap_or(ExitCode::Unavailable),
        MuxResponse::Digest(_) => ExitCode::Match,
        MuxResponse::Error { code, .. } => {
            ExitCode::try_from(*code).unwrap_or(ExitCode::Unavailable)
        }
        MuxResponse::ShuttingDown => ExitCode::Match,
        _ => ExitCode::Match,
    }
}

/// Running Local Multiplexer daemon handle (for tests and graceful shutdown).
pub struct MuxDaemon {
    socket_path: PathBuf,
    sock_dev: u64,
    sock_ino: u64,
    _lock_guard: SocketLockGuard,
    shutdown_flag: Arc<AtomicBool>,
    cmd_tx: Sender<EngineCommand>,
    wakeup: Arc<WakeupPipe>,
    engine_handle: Option<thread::JoinHandle<MuxStats>>,
    io_handle: Option<thread::JoinHandle<()>>,
}

impl MuxDaemon {
    pub fn start(
        socket_path: PathBuf,
        connector: Arc<dyn UpstreamConnector>,
        config: MuxConfig,
        external_shutdown: Option<&'static AtomicBool>,
    ) -> Result<Self, MuxError> {
        let lock_guard = prepare_bind_socket(&socket_path)?;
        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| MuxError::Io(format!("bind {}: {e}", socket_path.display())))?;
        if let Err(err) = set_socket_permissions_0600(&socket_path) {
            let _ = fs::remove_file(&socket_path);
            return Err(err);
        }
        let (sock_dev, sock_ino) = match socket_identity(&socket_path) {
            Ok(id) => id,
            Err(err) => {
                let _ = fs::remove_file(&socket_path);
                return Err(err);
            }
        };
        if let Err(e) = listener.set_nonblocking(true) {
            unlink_if_same_socket(&socket_path, sock_dev, sock_ino);
            return Err(MuxError::Io(format!("set_nonblocking: {e}")));
        }
        let wakeup = match WakeupPipe::new() {
            Ok(p) => Arc::new(p),
            Err(err) => {
                unlink_if_same_socket(&socket_path, sock_dev, sock_ino);
                return Err(err);
            }
        };

        let outbound_queue: OutboundQueue = Arc::new(Mutex::new(VecDeque::new()));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let engine_finished = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx): (Sender<EngineCommand>, Receiver<EngineCommand>) = mpsc::channel();
        let max_clients = config.max_waiters.saturating_mul(2);
        let client_read_timeout = config.client_read_timeout;

        let eng_shutdown = Arc::clone(&shutdown_flag);
        let eng_finished = Arc::clone(&engine_finished);
        let eng_wakeup = Arc::clone(&wakeup);
        let eng_sock_str = socket_path.display().to_string();
        let engine_handle = thread::spawn(move || {
            let mut engine = MuxEngine::new(config, connector, eng_sock_str);
            loop {
                if eng_shutdown.load(Ordering::SeqCst)
                    || external_shutdown.is_some_and(|flag| flag.load(Ordering::SeqCst))
                {
                    break;
                }
                while let Ok(cmd) = cmd_rx.try_recv() {
                    handle_engine_command(cmd, &mut engine, &eng_shutdown);
                }
                if eng_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                engine.step_io();
                engine.tick_timers();
                if engine.waiters.is_empty() && !eng_shutdown.load(Ordering::SeqCst) {
                    match cmd_rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(cmd) => {
                            handle_engine_command(cmd, &mut engine, &eng_shutdown);
                            while let Ok(extra) = cmd_rx.try_recv() {
                                handle_engine_command(extra, &mut engine, &eng_shutdown);
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            }
            engine.shutdown();
            eng_shutdown.store(true, Ordering::SeqCst);
            eng_finished.store(true, Ordering::SeqCst);
            eng_wakeup.notify();
            engine.stats()
        });

        let io_shutdown = Arc::clone(&shutdown_flag);
        let io_engine_finished = Arc::clone(&engine_finished);
        let io_wakeup = Arc::clone(&wakeup);
        let io_queue = Arc::clone(&outbound_queue);
        let io_cmd_tx = cmd_tx.clone();
        let io_started = Instant::now();
        let io_handle = thread::spawn(move || {
            run_poll_io_loop(
                listener,
                io_cmd_tx,
                io_queue,
                io_wakeup,
                io_shutdown,
                io_engine_finished,
                external_shutdown,
                io_started,
                max_clients,
                client_read_timeout,
            );
        });

        Ok(Self {
            socket_path,
            sock_dev,
            sock_ino,
            _lock_guard: lock_guard,
            shutdown_flag,
            cmd_tx,
            wakeup,
            engine_handle: Some(engine_handle),
            io_handle: Some(io_handle),
        })
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn stop(mut self) -> Option<MuxStats> {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let _ = self.cmd_tx.send(EngineCommand::Shutdown);
        self.wakeup.notify();
        let stats = self.engine_handle.take().and_then(|h| h.join().ok());
        self.wakeup.notify();
        if let Some(h) = self.io_handle.take() {
            let _ = h.join();
        }
        unlink_if_same_socket(&self.socket_path, self.sock_dev, self.sock_ino);
        stats
    }

    pub fn wait(mut self) -> Option<MuxStats> {
        let stats = self.engine_handle.take().and_then(|h| h.join().ok());
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.wakeup.notify();
        if let Some(h) = self.io_handle.take() {
            let _ = h.join();
        }
        unlink_if_same_socket(&self.socket_path, self.sock_dev, self.sock_ino);
        stats
    }
}

impl Drop for MuxDaemon {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let _ = self.cmd_tx.send(EngineCommand::Shutdown);
        self.wakeup.notify();
        if let Some(h) = self.engine_handle.take() {
            let _ = h.join();
        }
        self.wakeup.notify();
        if let Some(h) = self.io_handle.take() {
            let _ = h.join();
        }
        unlink_if_same_socket(&self.socket_path, self.sock_dev, self.sock_ino);
    }
}

fn handle_engine_command(cmd: EngineCommand, engine: &mut MuxEngine, eng_shutdown: &AtomicBool) {
    match cmd {
        EngineCommand::Subscribe {
            waiter_id,
            subscription,
            since,
            reply,
        } => {
            engine.add_waiter(waiter_id, subscription, since, reply);
        }
        EngineCommand::Unsubscribe { waiter_id } => {
            engine.remove_waiter(&waiter_id);
        }
        EngineCommand::Status { reply } => {
            let s = engine.stats();
            reply.send(MuxResponse::Status {
                pid: std::process::id(),
                uptime_secs: s.uptime_secs,
                active_waiters: s.active_waiters,
                primary_connected: s.primary_connected,
                rotation_count: s.rotation_count,
                reconnect_count: s.reconnect_count,
                socket_path: engine.socket_path.clone(),
            });
        }
        EngineCommand::Shutdown => {
            eng_shutdown.store(true, Ordering::SeqCst);
        }
    }
}

enum ClientPhase {
    ReadingRequest {
        buf: Vec<u8>,
        deadline: Option<Instant>,
    },
    Active {
        subscribed: bool,
        is_streaming: bool,
    },
    Closing,
}

struct ClientConn {
    waiter_id: String,
    stream: UnixStream,
    phase: ClientPhase,
    write_buf: VecDeque<u8>,
    write_deadline: Option<Instant>,
    close_after_flush: bool,
}

impl ClientConn {
    fn is_subscribed(&self) -> bool {
        matches!(
            self.phase,
            ClientPhase::Active {
                subscribed: true,
                ..
            }
        )
    }

    fn is_streaming(&self) -> bool {
        matches!(
            self.phase,
            ClientPhase::Active {
                is_streaming: true,
                ..
            }
        )
    }

    fn enqueue_response(&mut self, resp: &MuxResponse, write_timeout: Duration) -> bool {
        let Ok(bytes) = encode_ipc_frame(resp, MAX_IPC_FRAME_BYTES) else {
            return false;
        };
        if self.write_buf.len().saturating_add(bytes.len()) > MAX_CLIENT_WRITE_BUF_BYTES {
            return false;
        }
        let was_empty = self.write_buf.is_empty();
        self.write_buf.extend(bytes);
        if was_empty {
            self.write_deadline = Instant::now().checked_add(write_timeout);
        }
        if !(self.is_streaming() && matches!(resp, MuxResponse::Digest(_))) {
            self.close_after_flush = true;
            self.phase = ClientPhase::Closing;
        }
        true
    }

    fn try_flush(&mut self, write_timeout: Duration) -> FlushOutcome {
        while !self.write_buf.is_empty() {
            let (first, second) = self.write_buf.as_slices();
            let slice = if !first.is_empty() { first } else { second };
            match self.stream.write(slice) {
                Ok(0) => return FlushOutcome::Error,
                Ok(n) => {
                    self.write_buf.drain(..n);
                    if self.write_buf.is_empty() {
                        self.write_deadline = None;
                    } else if n > 0 {
                        self.write_deadline = Instant::now().checked_add(write_timeout);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return FlushOutcome::Pending,
                Err(_) => return FlushOutcome::Error,
            }
        }
        self.write_deadline = None;
        if self.close_after_flush {
            FlushOutcome::DoneClose
        } else {
            FlushOutcome::Pending
        }
    }
}

enum FlushOutcome {
    Pending,
    DoneClose,
    Error,
}

enum ReadRequestOutcome {
    Incomplete,
    Complete(Vec<u8>),
    TooLarge,
    EofEmpty,
    Error,
}

fn read_request_nonblocking(stream: &mut UnixStream, buf: &mut Vec<u8>) -> ReadRequestOutcome {
    let mut stack = [0u8; 4096];
    let limit = MAX_IPC_FRAME_BYTES.saturating_add(1);
    loop {
        let remaining = limit.saturating_sub(buf.len());
        if remaining == 0 {
            return ReadRequestOutcome::TooLarge;
        }
        let to_read = stack.len().min(remaining);
        match stream.read(&mut stack[..to_read]) {
            Ok(0) => {
                if buf.is_empty() {
                    return ReadRequestOutcome::EofEmpty;
                }
                return ReadRequestOutcome::Complete(std::mem::take(buf));
            }
            Ok(n) => {
                let chunk = &stack[..n];
                if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                    buf.extend_from_slice(&chunk[..=pos]);
                    if buf.len() > MAX_IPC_FRAME_BYTES {
                        return ReadRequestOutcome::TooLarge;
                    }
                    return ReadRequestOutcome::Complete(std::mem::take(buf));
                }
                buf.extend_from_slice(chunk);
                if buf.len() > MAX_IPC_FRAME_BYTES {
                    return ReadRequestOutcome::TooLarge;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return ReadRequestOutcome::Incomplete;
            }
            Err(_) => return ReadRequestOutcome::Error,
        }
    }
}

fn active_peer_disconnected(stream: &mut UnixStream) -> bool {
    const MAX_DRAIN_BYTES: usize = 4096;
    let mut buf = [0u8; 256];
    let mut drained = 0usize;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                drained = drained.saturating_add(n);
                if drained >= MAX_DRAIN_BYTES {
                    return true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
}

fn remove_client(
    clients: &mut BTreeMap<u64, ClientConn>,
    client_id: u64,
    cmd_tx: &Sender<EngineCommand>,
    unsubscribe_if_subscribed: bool,
) {
    if let Some(conn) = clients.remove(&client_id)
        && unsubscribe_if_subscribed
        && conn.is_subscribed()
    {
        let _ = cmd_tx.send(EngineCommand::Unsubscribe {
            waiter_id: conn.waiter_id,
        });
    }
}

fn duration_to_poll_timeout_ms(dur: Duration) -> libc::c_int {
    let ms = dur.as_nanos().saturating_add(999_999) / 1_000_000;
    ms.clamp(1, i32::MAX as u128) as libc::c_int
}

#[allow(clippy::too_many_arguments)]
fn run_poll_io_loop(
    listener: UnixListener,
    cmd_tx: Sender<EngineCommand>,
    outbound_queue: OutboundQueue,
    wakeup: Arc<WakeupPipe>,
    shutdown_flag: Arc<AtomicBool>,
    engine_finished: Arc<AtomicBool>,
    external_shutdown: Option<&'static AtomicBool>,
    started_at: Instant,
    max_clients: usize,
    client_read_timeout: Duration,
) {
    let mut clients: BTreeMap<u64, ClientConn> = BTreeMap::new();
    let mut next_id: u64 = 1;
    let mut draining = false;
    let mut shutdown_deadline: Option<Instant> = None;
    let mut accept_paused_until: Option<Instant> = None;
    let mut pollfds: Vec<libc::pollfd> = Vec::new();
    let mut client_poll_entries: Vec<(u64, usize)> = Vec::new();
    let mut local_out: VecDeque<(u64, OutboundItem)> = VecDeque::new();
    let write_timeout = client_read_timeout;

    let drain_outbound = |clients: &mut BTreeMap<u64, ClientConn>,
                          local_out: &mut VecDeque<(u64, OutboundItem)>| {
        {
            let mut guard = outbound_queue.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::swap(&mut *guard, local_out);
        }
        while let Some((cid, item)) = local_out.pop_front() {
            let Some(conn) = clients.get_mut(&cid) else {
                continue;
            };
            match item {
                OutboundItem::Response(resp) => {
                    if !conn.enqueue_response(&resp, write_timeout) {
                        remove_client(clients, cid, &cmd_tx, true);
                        continue;
                    }
                    match conn.try_flush(write_timeout) {
                        FlushOutcome::Pending => {}
                        FlushOutcome::DoneClose => remove_client(clients, cid, &cmd_tx, false),
                        FlushOutcome::Error => remove_client(clients, cid, &cmd_tx, true),
                    }
                }
                OutboundItem::Close => {
                    conn.close_after_flush = true;
                    conn.phase = ClientPhase::Closing;
                    match conn.try_flush(write_timeout) {
                        FlushOutcome::Pending => {}
                        FlushOutcome::DoneClose | FlushOutcome::Error => {
                            remove_client(clients, cid, &cmd_tx, false);
                        }
                    }
                }
            }
        }
    };

    loop {
        let now = Instant::now();
        let should_drain = draining
            || shutdown_flag.load(Ordering::SeqCst)
            || external_shutdown.is_some_and(|flag| flag.load(Ordering::SeqCst));
        if should_drain && !draining {
            draining = true;
            shutdown_deadline = now.checked_add(SHUTDOWN_DRAIN_DURATION);
            let reading_ids: Vec<u64> = clients
                .iter()
                .filter_map(|(&cid, conn)| {
                    if matches!(conn.phase, ClientPhase::ReadingRequest { .. }) {
                        Some(cid)
                    } else {
                        None
                    }
                })
                .collect();
            for cid in reading_ids {
                remove_client(&mut clients, cid, &cmd_tx, false);
            }
        }

        // Load engine_finished BEFORE draining outbound so every response pushed before
        // engine.shutdown() completed is guaranteed visible when checking all_flushed.
        let finished = engine_finished.load(Ordering::SeqCst);
        drain_outbound(&mut clients, &mut local_out);

        if draining {
            let all_flushed = clients.values().all(|c| c.write_buf.is_empty());
            let dl_expired = shutdown_deadline.is_some_and(|dl| Instant::now() >= dl);
            if clients.is_empty() || (finished && all_flushed) || dl_expired {
                break;
            }
        } else {
            // Expire stalled ReadingRequest and slow-writing clients without affecting siblings.
            let expired_ids: Vec<(u64, bool)> = clients
                .iter()
                .filter_map(|(&cid, conn)| {
                    let read_expired = matches!(
                        conn.phase,
                        ClientPhase::ReadingRequest {
                            deadline: Some(deadline),
                            ..
                        } if now >= deadline
                    );
                    if read_expired {
                        return Some((cid, false));
                    }
                    if conn.write_deadline.is_some_and(|dl| now >= dl) {
                        return Some((cid, true));
                    }
                    None
                })
                .collect();
            for (cid, unsub) in expired_ids {
                remove_client(&mut clients, cid, &cmd_tx, unsub);
            }
        }

        pollfds.clear();
        client_poll_entries.clear();

        pollfds.push(libc::pollfd {
            fd: wakeup.read_fd(),
            events: libc::POLLIN,
            revents: 0,
        });

        let mut min_deadline: Option<Instant> = None;
        let fold_deadline = |min_dl: &mut Option<Instant>, candidate: Option<Instant>| {
            if let Some(dl) = candidate {
                *min_dl = Some(match *min_dl {
                    Some(prev) => prev.min(dl),
                    None => dl,
                });
            }
        };

        let listener_idx = if draining {
            None
        } else if accept_paused_until.is_some_and(|until| now < until) {
            fold_deadline(&mut min_deadline, accept_paused_until);
            None
        } else {
            accept_paused_until = None;
            let idx = pollfds.len();
            pollfds.push(libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            Some(idx)
        };
        for (&cid, conn) in &clients {
            let mut events: libc::c_short = 0;
            match conn.phase {
                ClientPhase::ReadingRequest { deadline, .. } => {
                    events |= libc::POLLIN;
                    fold_deadline(&mut min_deadline, deadline);
                }
                ClientPhase::Active {
                    subscribed: true, ..
                } => {
                    events |= libc::POLLIN;
                }
                ClientPhase::Active {
                    subscribed: false, ..
                }
                | ClientPhase::Closing => {}
            }
            if !conn.write_buf.is_empty() {
                events |= libc::POLLOUT;
                fold_deadline(&mut min_deadline, conn.write_deadline);
            }
            // Omit half-closed async Status clients (events == 0) until a reply is queued
            // so SHUT_WR does not drop them prematurely or spin on level-triggered POLLHUP.
            if events == 0 {
                continue;
            }
            let idx = pollfds.len();
            pollfds.push(libc::pollfd {
                fd: conn.stream.as_raw_fd(),
                events,
                revents: 0,
            });
            client_poll_entries.push((cid, idx));
        }

        let timeout_ms = if draining {
            match shutdown_deadline {
                Some(dl) => {
                    duration_to_poll_timeout_ms(dl.saturating_duration_since(Instant::now()))
                }
                None => -1,
            }
        } else if let Some(dl) = min_deadline {
            duration_to_poll_timeout_ms(dl.saturating_duration_since(Instant::now()))
        } else {
            -1
        };

        let rc = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if (pollfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
        if (pollfds[0].revents & libc::POLLIN) != 0 {
            wakeup.drain();
            drain_outbound(&mut clients, &mut local_out);
        }

        if let Some(l_idx) = listener_idx {
            if (pollfds[l_idx].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                break;
            }
            if (pollfds[l_idx].revents & libc::POLLIN) != 0 && !draining {
                let mut accepted = 0usize;
                while accepted < MAX_ACCEPTS_PER_TICK {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            accepted += 1;
                            if verify_peer_uid(&stream).is_err() {
                                continue;
                            }
                            if clients.len() >= max_clients {
                                continue;
                            }
                            if stream.set_nonblocking(true).is_err() {
                                continue;
                            }
                            let cid = next_id;
                            next_id += 1;
                            clients.insert(
                                cid,
                                ClientConn {
                                    waiter_id: format!("w{cid}"),
                                    stream,
                                    phase: ClientPhase::ReadingRequest {
                                        buf: Vec::new(),
                                        deadline: Instant::now().checked_add(client_read_timeout),
                                    },
                                    write_buf: VecDeque::new(),
                                    write_deadline: None,
                                    close_after_flush: false,
                                },
                            );
                        }
                        Err(e)
                            if e.kind() == io::ErrorKind::Interrupted
                                || e.kind() == io::ErrorKind::ConnectionAborted =>
                        {
                            continue;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            accept_paused_until = Instant::now().checked_add(ACCEPT_ERROR_BACKOFF);
                            break;
                        }
                    }
                }
            }
        }

        for (cid, p_idx) in client_poll_entries.drain(..) {
            let revents = pollfds[p_idx].revents;
            if revents == 0 {
                continue;
            }
            if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                remove_client(&mut clients, cid, &cmd_tx, true);
                continue;
            }

            if (revents & libc::POLLOUT) != 0 {
                let flush_res = clients.get_mut(&cid).map(|c| c.try_flush(write_timeout));
                match flush_res {
                    Some(FlushOutcome::DoneClose) => {
                        remove_client(&mut clients, cid, &cmd_tx, false);
                        continue;
                    }
                    Some(FlushOutcome::Error) => {
                        remove_client(&mut clients, cid, &cmd_tx, true);
                        continue;
                    }
                    Some(FlushOutcome::Pending) | None => {}
                }
            }

            let mut transitioned_from_read = false;
            if (revents & libc::POLLIN) != 0 {
                let mut remove_unsub: Option<bool> = None;
                let mut trigger_shutdown = false;
                if let Some(conn) = clients.get_mut(&cid) {
                    match &mut conn.phase {
                        ClientPhase::ReadingRequest { buf, .. } => {
                            let outcome = read_request_nonblocking(&mut conn.stream, buf);
                            match outcome {
                                ReadRequestOutcome::Incomplete => {}
                                ReadRequestOutcome::EofEmpty | ReadRequestOutcome::Error => {
                                    remove_unsub = Some(false);
                                }
                                ReadRequestOutcome::TooLarge => {
                                    transitioned_from_read = true;
                                    let resp = MuxResponse::Error {
                                        code: ExitCode::UsageError.as_u8(),
                                        message: format!(
                                            "frame too large (exceeded {MAX_IPC_FRAME_BYTES} bytes)"
                                        ),
                                    };
                                    if !conn.enqueue_response(&resp, write_timeout) {
                                        remove_unsub = Some(false);
                                    } else {
                                        match conn.try_flush(write_timeout) {
                                            FlushOutcome::Pending => {}
                                            FlushOutcome::DoneClose | FlushOutcome::Error => {
                                                remove_unsub = Some(false);
                                            }
                                        }
                                    }
                                }
                                ReadRequestOutcome::Complete(mut raw) => {
                                    if raw.ends_with(b"\n") {
                                        raw.pop();
                                    }
                                    if raw.ends_with(b"\r") {
                                        raw.pop();
                                    }
                                    if raw.is_empty() {
                                        remove_unsub = Some(false);
                                    } else {
                                        match serde_json::from_slice::<MuxRequest>(&raw) {
                                            Err(err) => {
                                                transitioned_from_read = true;
                                                let resp = MuxResponse::Error {
                                                    code: ExitCode::UsageError.as_u8(),
                                                    message: format!("invalid frame: {err}"),
                                                };
                                                if !conn.enqueue_response(&resp, write_timeout) {
                                                    remove_unsub = Some(false);
                                                } else {
                                                    match conn.try_flush(write_timeout) {
                                                        FlushOutcome::Pending => {}
                                                        FlushOutcome::DoneClose
                                                        | FlushOutcome::Error => {
                                                            remove_unsub = Some(false);
                                                        }
                                                    }
                                                }
                                            }
                                            Ok(MuxRequest::Ping) => {
                                                transitioned_from_read = true;
                                                let resp = MuxResponse::Pong {
                                                    pid: std::process::id(),
                                                    uptime_secs: started_at.elapsed().as_secs(),
                                                };
                                                if !conn.enqueue_response(&resp, write_timeout) {
                                                    remove_unsub = Some(false);
                                                } else {
                                                    match conn.try_flush(write_timeout) {
                                                        FlushOutcome::Pending => {}
                                                        FlushOutcome::DoneClose
                                                        | FlushOutcome::Error => {
                                                            remove_unsub = Some(false);
                                                        }
                                                    }
                                                }
                                            }
                                            Ok(MuxRequest::Status) => {
                                                transitioned_from_read = true;
                                                conn.phase = ClientPhase::Active {
                                                    subscribed: false,
                                                    is_streaming: false,
                                                };
                                                let reply = ReplyChannel::Daemon {
                                                    client_id: cid,
                                                    queue: Arc::clone(&outbound_queue),
                                                    wakeup: Arc::clone(&wakeup),
                                                };
                                                if cmd_tx
                                                    .send(EngineCommand::Status { reply })
                                                    .is_err()
                                                {
                                                    remove_unsub = Some(false);
                                                }
                                            }
                                            Ok(MuxRequest::Shutdown) => {
                                                transitioned_from_read = true;
                                                trigger_shutdown = true;
                                                if !conn.enqueue_response(
                                                    &MuxResponse::ShuttingDown,
                                                    write_timeout,
                                                ) {
                                                    remove_unsub = Some(false);
                                                } else {
                                                    match conn.try_flush(write_timeout) {
                                                        FlushOutcome::Pending => {}
                                                        FlushOutcome::DoneClose
                                                        | FlushOutcome::Error => {
                                                            remove_unsub = Some(false);
                                                        }
                                                    }
                                                }
                                                let _ = cmd_tx.send(EngineCommand::Shutdown);
                                            }
                                            Ok(MuxRequest::Subscribe {
                                                subscription,
                                                since,
                                            }) => {
                                                let is_streaming = matches!(
                                                    &subscription,
                                                    SubscriptionSpec::Watch(w) if !w.exit_on_batch
                                                );
                                                let reply = ReplyChannel::Daemon {
                                                    client_id: cid,
                                                    queue: Arc::clone(&outbound_queue),
                                                    wakeup: Arc::clone(&wakeup),
                                                };
                                                if cmd_tx
                                                    .send(EngineCommand::Subscribe {
                                                        waiter_id: conn.waiter_id.clone(),
                                                        subscription,
                                                        since,
                                                        reply,
                                                    })
                                                    .is_err()
                                                {
                                                    transitioned_from_read = true;
                                                    let resp = MuxResponse::Error {
                                                        code: ExitCode::Unavailable.as_u8(),
                                                        message: "multiplexer shutting down"
                                                            .to_owned(),
                                                    };
                                                    if !conn.enqueue_response(&resp, write_timeout)
                                                    {
                                                        remove_unsub = Some(false);
                                                    } else {
                                                        match conn.try_flush(write_timeout) {
                                                            FlushOutcome::Pending => {}
                                                            FlushOutcome::DoneClose
                                                            | FlushOutcome::Error => {
                                                                remove_unsub = Some(false);
                                                            }
                                                        }
                                                    }
                                                } else {
                                                    transitioned_from_read = true;
                                                    conn.phase = ClientPhase::Active {
                                                        subscribed: true,
                                                        is_streaming,
                                                    };
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        ClientPhase::Active { .. } => {
                            if active_peer_disconnected(&mut conn.stream) {
                                remove_unsub = Some(true);
                            }
                        }
                        ClientPhase::Closing => {}
                    }
                }
                if let Some(unsub) = remove_unsub {
                    remove_client(&mut clients, cid, &cmd_tx, unsub);
                }
                if trigger_shutdown {
                    shutdown_flag.store(true, Ordering::SeqCst);
                    break;
                }
            }

            if (revents & libc::POLLHUP) != 0
                && let Some(conn) = clients.get(&cid)
            {
                let keep_for_half_close = matches!(
                    conn.phase,
                    ClientPhase::Active {
                        subscribed: false,
                        ..
                    }
                ) || (matches!(conn.phase, ClientPhase::Closing)
                    && !conn.write_buf.is_empty()
                    && (transitioned_from_read || (revents & libc::POLLOUT) != 0));
                if !keep_for_half_close {
                    remove_client(&mut clients, cid, &cmd_tx, true);
                }
            }
        }
    }

    shutdown_flag.store(true, Ordering::SeqCst);
    let _ = cmd_tx.send(EngineCommand::Shutdown);
    for (_, conn) in clients {
        if conn.is_subscribed() {
            let _ = cmd_tx.send(EngineCommand::Unsubscribe {
                waiter_id: conn.waiter_id,
            });
        }
    }
}

/// Send one request to a running Local Multiplexer daemon after verifying strict socket security.
pub fn send_mux_request(
    path: &Path,
    req: &MuxRequest,
    read_timeout: Option<Duration>,
) -> Result<MuxResponse, MuxError> {
    if let Some(parent) = path.parent() {
        verify_secure_dir(parent)?;
    }
    verify_socket_file(path, true)?;
    let mut stream = UnixStream::connect(path)
        .map_err(|e| MuxError::IoKind(e.kind(), format!("connect {}: {e}", path.display())))?;
    let _ = stream.set_read_timeout(read_timeout);
    write_ipc_frame(&mut stream, req, MAX_IPC_FRAME_BYTES).map_err(|e| match e {
        wfg_proto::ProtoError::Io(msg) => MuxError::Io(msg),
        other => MuxError::Protocol(other.to_string()),
    })?;
    let mut reader = BufReader::new(stream);
    match read_ipc_frame::<MuxResponse, _>(&mut reader, MAX_IPC_FRAME_BYTES) {
        Ok(Some(resp)) => Ok(resp),
        Ok(None) => Err(MuxError::Io(
            "daemon closed connection without response".to_owned(),
        )),
        Err(wfg_proto::ProtoError::Io(msg)) => {
            if msg.contains("timed out") || msg.contains("Resource temporarily unavailable") {
                Err(MuxError::IoKind(io::ErrorKind::TimedOut, msg))
            } else {
                Err(MuxError::Io(msg))
            }
        }
        Err(other) => Err(MuxError::Protocol(other.to_string())),
    }
}

/// Subscribe via the Local Multiplexer daemon if running and valid (and `!no_mux`),
/// invoking `on_response` for every emitted response (`Digest` batches during `--stream`,
/// or the single terminal verdict/batch). Falls back cleanly to direct upstream on
/// missing/stale sockets or broken IPC connections.
pub fn subscribe_with_fallback_streaming<F: FnMut(MuxResponse)>(
    socket_path: &Path,
    subscription: SubscriptionSpec,
    since: Option<String>,
    no_mux: bool,
    fallback_connector: Arc<dyn UpstreamConnector>,
    config: MuxConfig,
    mut on_response: F,
) -> Option<ExitCode> {
    let repo = subscription.repo().to_owned();
    let target = match &subscription {
        SubscriptionSpec::Wait(w) => w.target_label(),
        SubscriptionSpec::Watch(_) => "watch".to_owned(),
    };

    if !no_mux && fs::symlink_metadata(socket_path).is_ok() {
        let mut saw_any = false;
        let is_streaming = matches!(
            &subscription,
            SubscriptionSpec::Watch(w) if !w.exit_on_batch
        );
        let setup_res = (|| -> Result<UnixStream, MuxError> {
            if let Some(parent) = socket_path.parent() {
                verify_secure_dir(parent)?;
            }
            verify_socket_file(socket_path, true)?;
            let mut stream = UnixStream::connect(socket_path).map_err(|e| {
                MuxError::IoKind(e.kind(), format!("connect {}: {e}", socket_path.display()))
            })?;
            let read_timeout = subscription
                .timeout_secs()
                .map(|s| Duration::from_secs(s.saturating_add(1)));
            let _ = stream.set_read_timeout(read_timeout);
            let req = MuxRequest::Subscribe {
                subscription: subscription.clone(),
                since: since.clone(),
            };
            write_ipc_frame(&mut stream, &req, MAX_IPC_FRAME_BYTES).map_err(|e| match e {
                wfg_proto::ProtoError::Io(msg) => MuxError::Io(msg),
                other => MuxError::Protocol(other.to_string()),
            })?;
            Ok(stream)
        })();

        match setup_res {
            Ok(stream) => {
                let mut reader = BufReader::new(stream);
                loop {
                    match read_ipc_frame::<MuxResponse, _>(&mut reader, MAX_IPC_FRAME_BYTES) {
                        Ok(Some(resp)) => {
                            saw_any = true;
                            let code = response_exit_code(&resp);
                            let keep = is_streaming && matches!(resp, MuxResponse::Digest(_));
                            on_response(resp);
                            if !keep {
                                return Some(code);
                            }
                        }
                        Ok(None) => {
                            if saw_any {
                                return Some(ExitCode::Match);
                            }
                            break; // fall back to direct
                        }
                        Err(wfg_proto::ProtoError::Io(msg))
                            if msg.contains("timed out")
                                || msg.contains("Resource temporarily unavailable") =>
                        {
                            let v = VerdictOutput::simple(
                                Verdict::Timeout,
                                repo,
                                target,
                                Some("deadline reached".to_owned()),
                            );
                            on_response(MuxResponse::Verdict(Box::new(v)));
                            return Some(ExitCode::Timeout);
                        }
                        Err(wfg_proto::ProtoError::Io(_)) if !saw_any => {
                            break; // broken pipe/reset before any frame -> fall back
                        }
                        Err(err) => {
                            let v = VerdictOutput::simple(
                                Verdict::Unavailable,
                                repo,
                                target,
                                Some(err.to_string()),
                            );
                            on_response(MuxResponse::Verdict(Box::new(v)));
                            return Some(ExitCode::Unavailable);
                        }
                    }
                }
            }
            Err(MuxError::Io(_)) | Err(MuxError::IoKind(_, _)) => {
                // Daemon not running or stale socket — fall back cleanly.
            }
            Err(err) => {
                let v = VerdictOutput::simple(
                    Verdict::Unavailable,
                    repo,
                    target,
                    Some(err.to_string()),
                );
                on_response(MuxResponse::Verdict(Box::new(v)));
                return Some(ExitCode::Unavailable);
            }
        }
    }

    run_direct_subscription_with_callback(
        subscription,
        since,
        fallback_connector,
        config,
        on_response,
    )
}

/// Subscribe via the Local Multiplexer daemon if running and valid (and `!no_mux`),
/// or cleanly fall back to a direct single-process upstream connection.
pub fn subscribe_with_fallback(
    socket_path: &Path,
    subscription: SubscriptionSpec,
    since: Option<String>,
    no_mux: bool,
    fallback_connector: Arc<dyn UpstreamConnector>,
    config: MuxConfig,
) -> MuxResponse {
    let mut last = None;
    let _ = subscribe_with_fallback_streaming(
        socket_path,
        subscription,
        since,
        no_mux,
        fallback_connector,
        config,
        |resp| last = Some(resp),
    );
    last.unwrap_or_else(|| MuxResponse::Error {
        code: ExitCode::Unavailable.as_u8(),
        message: "wait terminated without verdict".to_owned(),
    })
}

fn map_digest_window_secs(window_secs: u64) -> String {
    if window_secs <= 60 {
        "1m".to_owned()
    } else if window_secs <= 5 * 60 {
        "5m".to_owned()
    } else if window_secs <= 15 * 60 {
        "15m".to_owned()
    } else {
        "30m".to_owned()
    }
}

fn non_empty_vec(items: &[String]) -> Option<Vec<String>> {
    if items.is_empty() {
        None
    } else {
        Some(items.to_vec())
    }
}

pub fn build_wire_wait_target(spec: &WaitSpec) -> Option<WireWaitTarget> {
    let cancel_grace_ms = Some(spec.cancel_grace_secs.saturating_mul(1000));
    let ignore = non_empty_vec(&spec.ignore);
    let await_check = non_empty_vec(&spec.await_check);
    let exclude_author = non_empty_vec(&spec.exclude_author);
    let quiet = (!spec.quiet.is_empty()).then(|| spec.quiet.clone());
    let since_seq = spec.since.as_deref().and_then(|c| parse_cursor(c).ok());

    match spec.target {
        WaitTarget::Pr(PrMode::Ready) => {
            if spec.pr_numbers.is_empty() {
                return None;
            }
            let pr_numbers = if spec.pr_numbers.len() > 1 {
                Some(spec.pr_numbers.clone())
            } else {
                None
            };
            Some(WireWaitTarget::PrReady {
                pr_number: spec.pr_numbers[0],
                pr_numbers,
                allow_draft: Some(false),
                require_mergeable: Some(true),
                allow_threads: spec.allow_threads.then_some(true),
                head_sha: spec.head.clone(),
                follow_head: spec.follow_head.then_some(true),
                until: matches!(spec.until, CiUntil::Complete).then(|| "complete".to_owned()),
                fail_fast: spec.fail_fast.then_some(true),
                startup_grace_ms: None,
                cancel_grace_ms,
                ignore,
                await_check,
                quiet,
                exclude_author,
            })
        }
        WaitTarget::Pr(PrMode::Ci) => {
            if spec.pr_numbers.is_empty() {
                return None;
            }
            let pr_numbers = if spec.pr_numbers.len() > 1 {
                Some(spec.pr_numbers.clone())
            } else {
                None
            };
            Some(WireWaitTarget::PrCi {
                pr_number: spec.pr_numbers[0],
                pr_numbers,
                head_sha: spec.head.clone(),
                follow_head: spec.follow_head.then_some(true),
                until: matches!(spec.until, CiUntil::Complete).then(|| "complete".to_owned()),
                fail_fast: spec.fail_fast.then_some(true),
                startup_grace_ms: None,
                cancel_grace_ms,
                ignore,
                await_check,
                quiet,
                exclude_author,
            })
        }
        WaitTarget::Pr(PrMode::Quiet) => {
            if spec.pr_numbers.is_empty() || spec.quiet.is_empty() {
                return None;
            }
            let pr_numbers = if spec.pr_numbers.len() > 1 {
                Some(spec.pr_numbers.clone())
            } else {
                None
            };
            Some(WireWaitTarget::PrQuiet {
                pr_number: spec.pr_numbers[0],
                pr_numbers,
                head_sha: spec.head.clone(),
                follow_head: spec.follow_head.then_some(true),
                quiet: spec.quiet.clone(),
                exclude_author,
            })
        }
        WaitTarget::Pr(PrMode::Review) => {
            if spec.pr_numbers.len() != 1 {
                return None;
            }
            Some(WireWaitTarget::PrReview {
                pr_number: spec.pr_numbers[0],
                require_approval: None,
                state: None,
                author: spec.reviewer.clone(),
                exclude_author,
                marker: spec.marker.clone(),
                since: None,
                since_seq,
            })
        }
        WaitTarget::Pr(PrMode::Comment) => {
            if spec.pr_numbers.len() != 1 {
                return None;
            }
            Some(WireWaitTarget::PrComment {
                pr_number: spec.pr_numbers[0],
                author: spec.reviewer.clone(),
                exclude_author,
                marker: spec.marker.clone(),
                since: None,
                since_seq,
            })
        }
        WaitTarget::Pr(PrMode::Label) => {
            if spec.pr_numbers.len() != 1 {
                return None;
            }
            if !spec.added.is_empty() && !spec.removed.is_empty() {
                return None;
            }
            let (label, labels, mode) = if let Some(first) = spec.added.first() {
                let extra = if spec.added.len() > 1 {
                    Some(spec.added.clone())
                } else {
                    None
                };
                (first.clone(), extra, Some("present".to_owned()))
            } else {
                let first = spec.removed.first()?;
                let extra = if spec.removed.len() > 1 {
                    Some(spec.removed.clone())
                } else {
                    None
                };
                (first.clone(), extra, Some("absent".to_owned()))
            };
            Some(WireWaitTarget::PrLabel {
                pr_number: spec.pr_numbers[0],
                label,
                labels,
                mode,
            })
        }
        WaitTarget::Pr(PrMode::Queue) => {
            if spec.pr_numbers.len() != 1 {
                return None;
            }
            Some(WireWaitTarget::PrQueue {
                pr_number: spec.pr_numbers[0],
            })
        }
        WaitTarget::Pr(PrMode::Closed) => {
            if spec.pr_numbers.len() != 1 {
                return None;
            }
            Some(WireWaitTarget::PrClosed {
                pr_number: spec.pr_numbers[0],
            })
        }
        WaitTarget::Run => Some(WireWaitTarget::Run {
            run_id: spec.run_id,
            run_attempt: spec.attempt,
            workflow_id: None,
            workflow_name: spec.workflow.clone(),
            branch: spec.branch.clone(),
            head_sha: spec.sha.clone(),
            startup_grace_ms: None,
            cancel_grace_ms,
            ignore,
            await_check,
        }),
        WaitTarget::Status => Some(WireWaitTarget::Status {
            git_ref: spec.sha.clone().unwrap_or_else(|| "HEAD".to_owned()),
            context: spec.context.clone()?,
            head_sha: spec.sha.clone(),
        }),
        WaitTarget::Issue(mode) => {
            let issue_number = spec.issue_number?;
            let (mode_str, label, labels, label_mode, assignee, state) = match mode {
                IssueEventMode::Comment => {
                    (Some("comment".to_owned()), None, None, None, None, None)
                }
                IssueEventMode::Label => {
                    if !spec.added.is_empty() && !spec.removed.is_empty() {
                        return None;
                    }
                    if let Some(first) = spec.added.first() {
                        let extra = (spec.added.len() > 1).then(|| spec.added.clone());
                        (
                            Some("label".to_owned()),
                            Some(first.clone()),
                            extra,
                            Some("present".to_owned()),
                            None,
                            None,
                        )
                    } else if let Some(first) = spec.removed.first() {
                        let extra = (spec.removed.len() > 1).then(|| spec.removed.clone());
                        (
                            Some("label".to_owned()),
                            Some(first.clone()),
                            extra,
                            Some("absent".to_owned()),
                            None,
                            None,
                        )
                    } else {
                        (Some("label".to_owned()), None, None, None, None, None)
                    }
                }
                IssueEventMode::Closed => (
                    Some("closed".to_owned()),
                    None,
                    None,
                    None,
                    None,
                    Some("CLOSED".to_owned()),
                ),
                IssueEventMode::Assigned => (
                    Some("assigned".to_owned()),
                    None,
                    None,
                    None,
                    spec.reviewer.clone(),
                    None,
                ),
            };
            Some(WireWaitTarget::Issue {
                issue_number,
                mode: mode_str,
                label,
                labels,
                label_mode,
                assignee,
                state,
                author: spec.reviewer.clone(),
                exclude_author,
                marker: spec.marker.clone(),
                since: None,
                since_seq,
            })
        }
        WaitTarget::Release => Some(WireWaitTarget::Release {
            tag_pattern: spec.tag.clone(),
            include_prerelease: None,
            include_draft: None,
            since: None,
            since_seq,
        }),
        WaitTarget::Deploy => Some(WireWaitTarget::Deploy {
            environment: spec.environment.clone(),
            head_sha: spec.sha.clone(),
            git_ref: spec.branch.clone(),
            pr_number: spec.pr_numbers.first().copied(),
            since: None,
            since_seq,
        }),
        WaitTarget::Event => {
            let raw_key = spec.event_key.as_deref()?;
            let (event_type, action) = match raw_key.split_once('.') {
                Some((ev, act)) => (ev, Some(act)),
                None => (raw_key, None),
            };
            if event_type.is_empty()
                || event_type.contains('*')
                || event_type.contains('?')
                || action.is_some_and(|a| a.is_empty() || a.contains('*') || a.contains('?'))
            {
                return None;
            }
            Some(WireWaitTarget::Event {
                event_type: event_type.to_owned(),
                action: action.map(str::to_owned),
                actor: spec.reviewer.clone(),
                exclude_author,
                marker: spec.marker.clone(),
                pr_number: spec.pr_numbers.first().copied(),
                since: None,
                since_seq,
            })
        }
        WaitTarget::Composite => {
            let composite = spec.composite.as_deref()?;
            Some(WireWaitTarget::Composite {
                version: composite.version,
                expr: composite.expr.clone(),
                head_sha: composite.head_sha.clone(),
                follow_head: composite.follow_head,
                default_pr_number: composite.default_pr_number,
                since_seq: composite.since_seq.or(since_seq),
                label: composite.label.clone(),
            })
        }
    }
}

fn build_wire_interest(w: &WaiterState) -> WireInterest {
    match &w.subscription {
        SubscriptionSpec::Wait(spec) => {
            let pr_numbers = if let Some(composite) = spec.composite.as_deref()
                && spec.target == WaitTarget::Composite
            {
                let prs = composite.referenced_prs();
                if prs.is_empty() { None } else { Some(prs) }
            } else if spec.pr_numbers.is_empty() {
                None
            } else {
                Some(spec.pr_numbers.clone())
            };
            WireInterest {
                id: w.id.clone(),
                repo: spec.repo.clone(),
                pr_numbers,
                run_ids: spec.run_id.map(|id| vec![id]),
                events: None,
                since: w.current_cursor(),
                mode: "realtime".to_owned(),
                window: "5m".to_owned(),
                quiet_hours: None,
                urgent_on: Vec::new(),
                urgent_bypass_quiet_hours: true,
                ignore_self: None,
                ignore_bots: false,
                ignore_bot_patterns: Vec::new(),
                max_wakes_per_hour: 12,
                wait_target: build_wire_wait_target(spec),
            }
        }
        SubscriptionSpec::Watch(spec) => WireInterest {
            id: w.id.clone(),
            repo: spec.repo.clone(),
            pr_numbers: if spec.prs.is_empty() {
                None
            } else {
                Some(spec.prs.clone())
            },
            run_ids: None,
            events: None,
            since: w.current_cursor(),
            mode: if spec.realtime {
                "realtime".to_owned()
            } else {
                "digest".to_owned()
            },
            window: map_digest_window_secs(spec.window_secs),
            quiet_hours: spec.quiet_hours.clone(),
            urgent_on: spec.urgent_on.clone(),
            urgent_bypass_quiet_hours: true,
            ignore_self: if spec.ignore_self {
                Some(
                    spec.ignore_self_login
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "__self__".to_owned()),
                )
            } else {
                None
            },
            ignore_bots: spec.ignore_bots,
            ignore_bot_patterns: Vec::new(),
            max_wakes_per_hour: spec.max_wakes_per_hour.unwrap_or(12),
            wait_target: None,
        },
    }
}

fn current_rfc3339_secs() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{MockAction, MockUpstreamConnector};
    use wfg_proto::{PrMode, WaitSpec, WaitTarget, WatchSpec};

    fn make_check_event(seq: u64, delivery_id: &str, conclusion: &str) -> WfgEvent {
        WfgEvent {
            seq,
            delivery_id: delivery_id.to_owned(),
            repo: "owner/repo".to_owned(),
            event: "check_run".to_owned(),
            action: Some("completed".to_owned()),
            received_at: "2026-12-26T00:00:00Z".to_owned(),
            pr_numbers: vec![42],
            head_sha: Some("abc1234".to_owned()),
            run_id: Some(1),
            run_attempt: Some(1),
            actor: Some("bot".to_owned()),
            actor_is_bot: false,
            state: Some("completed".to_owned()),
            conclusion: Some(conclusion.to_owned()),
            context: Some("ci/test".to_owned()),
            label: None,
            marker: None,
            url: None,
        }
    }

    #[test]
    fn bounded_dedup_evicts_oldest_entries() {
        let mut d = BoundedDedup::new(2);
        assert!(d.insert("a"));
        assert!(!d.insert("a"));
        assert!(d.insert("b"));
        assert!(d.insert("c"));
        assert!(!d.insert("b"));
        assert!(d.insert("a"));
    }

    #[test]
    fn multiplexes_concurrent_waiters_over_single_upstream() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");

        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![
            MockAction::Sleep(Duration::from_millis(50)),
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(1, "d-1", "success")),
            }),
        ]);

        let _guard = daemon_test_guard();
        let daemon = MuxDaemon::start(
            sock.clone(),
            mock.clone(),
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
            None,
        )
        .expect("start daemon");

        let mut handles = Vec::new();
        for _ in 0..3 {
            let s = sock.clone();
            handles.push(thread::spawn(move || {
                let spec = SubscriptionSpec::Wait(Box::new(WaitSpec {
                    target: WaitTarget::Pr(PrMode::Ci),
                    repo: "owner/repo".to_owned(),
                    pr_numbers: vec![42],
                    timeout_secs: 5,
                    ..WaitSpec::default()
                }));
                send_mux_request(
                    &s,
                    &MuxRequest::Subscribe {
                        subscription: spec,
                        since: None,
                    },
                    Some(Duration::from_secs(5)),
                )
            }));
        }

        for h in handles {
            let resp = h.join().expect("thread").expect("ipc ok");
            match resp {
                MuxResponse::Verdict(v) => assert_eq!(v.verdict, Verdict::Green),
                other => panic!("expected Verdict::Green, got {other:?}"),
            }
        }

        assert_eq!(mock.total_connections(), 1);
        let _ = daemon.stop();
    }

    #[test]
    fn make_before_break_rotation_syncs_and_dedupes() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");

        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(1, "d-dup", "neutral")),
            }),
            MockAction::Sleep(Duration::from_millis(100)),
        ]);
        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(1, "d-dup", "neutral")),
            }),
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(2, "d-2", "success")),
            }),
        ]);

        let _guard = daemon_test_guard();
        let daemon = MuxDaemon::start(
            sock.clone(),
            mock.clone(),
            MuxConfig {
                rotate_after: Duration::from_millis(60),
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
            None,
        )
        .expect("start daemon");

        let spec = SubscriptionSpec::Watch(Box::new(WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            realtime: true,
            settle_secs: 1,
            exit_on_batch: true,
            timeout_secs: Some(5),
            ..WatchSpec::default()
        }));

        let resp = send_mux_request(
            &sock,
            &MuxRequest::Subscribe {
                subscription: spec,
                since: None,
            },
            Some(Duration::from_secs(5)),
        )
        .expect("subscribe");

        match resp {
            MuxResponse::Digest(batch) => {
                let ids: Vec<&str> = batch
                    .events
                    .iter()
                    .map(|e| e.delivery_id.as_str())
                    .collect();
                assert_eq!(ids, vec!["d-dup", "d-2"]);
                assert_eq!(batch.window_start_cursor, "seq_1");
                assert_eq!(batch.window_end_cursor, "seq_2");
            }
            other => panic!("expected Digest, got {other:?}"),
        }

        assert!(mock.total_connections() >= 2);
        assert!(!mock.sent_frames_for(1).is_empty());
        let stats = daemon.stop().expect("stats");
        assert!(stats.rotation_count >= 1);
    }

    #[test]
    fn scheduled_rotation_failure_keeps_healthy_primary_alive() {
        let mock = Arc::new(MockUpstreamConnector::new());
        // Connection 0 succeeds; next connect (rotation attempt) fails; conn 0 then emits match.
        mock.push_connect_outcomes(vec![false, true]);
        mock.push_connection_script(vec![
            MockAction::Sleep(Duration::from_millis(80)),
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(5, "d-5", "success")),
            }),
        ]);

        let spec = SubscriptionSpec::Wait(Box::new(WaitSpec {
            target: WaitTarget::Pr(PrMode::Ci),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            timeout_secs: 5,
            ..WaitSpec::default()
        }));

        let resp = run_direct_subscription(
            spec,
            None,
            mock.clone(),
            MuxConfig {
                rotate_after: Duration::from_millis(40),
                poll_interval: Duration::from_millis(10),
                reconnect_backoff_base: Duration::from_secs(5),
                ..MuxConfig::default()
            },
        );
        match resp {
            MuxResponse::Verdict(v) => assert_eq!(v.verdict, Verdict::Green),
            other => panic!("expected Green on surviving primary, got {other:?}"),
        }
        assert_eq!(mock.total_connections(), 1, "primary should stay alive");
    }

    #[test]
    fn cross_repo_events_do_not_advance_cursor_or_pollute_dedup() {
        let mock = Arc::new(MockUpstreamConnector::new());
        let mut other = make_check_event(999, "shared-id", "success");
        other.repo = "other/repo".to_owned();
        let target = make_check_event(7, "shared-id", "success");

        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(other),
            }),
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(target),
            }),
        ]);

        let spec = SubscriptionSpec::Watch(Box::new(WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            since: Some("seq_5".to_owned()),
            realtime: true,
            settle_secs: 0,
            exit_on_batch: true,
            timeout_secs: Some(5),
            ..WatchSpec::default()
        }));

        match run_direct_subscription(spec, Some("seq_5".to_owned()), mock, MuxConfig::default()) {
            MuxResponse::Digest(batch) => {
                assert_eq!(batch.events.len(), 1);
                assert_eq!(batch.window_start_cursor, "seq_5");
                assert_eq!(batch.window_end_cursor, "seq_7");
                assert_eq!(batch.events[0].repo, "owner/repo");
            }
            other => panic!("expected Digest, got {other:?}"),
        }
    }

    #[test]
    fn streaming_watch_emits_multiple_batches_and_advances_cursors() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(10, "d-10", "success")),
            }),
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(11, "d-11", "success")),
            }),
        ]);

        let spec = SubscriptionSpec::Watch(Box::new(WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            realtime: true,
            settle_secs: 0,
            exit_on_batch: false,
            timeout_secs: Some(1),
            ..WatchSpec::default()
        }));

        let mut batches = Vec::new();
        let exit = run_direct_subscription_with_callback(
            spec,
            Some("seq_9".to_owned()),
            mock,
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
            |resp| {
                if let MuxResponse::Digest(b) = resp {
                    batches.push(b);
                }
            },
        );
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].window_start_cursor, "seq_9");
        assert_eq!(batches[0].window_end_cursor, "seq_10");
        assert_eq!(batches[1].window_start_cursor, "seq_10");
        assert_eq!(batches[1].window_end_cursor, "seq_11");
        assert_eq!(exit, Some(ExitCode::Timeout));
    }

    #[test]
    fn non_realtime_watch_flushes_when_window_elapses() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![MockAction::Frame(GatewayServerFrame::Event {
            cursor: None,
            interest_id: None,
            suppressed_count: None,
            event: Box::new(make_check_event(3, "d-3", "success")),
        })]);

        let spec = SubscriptionSpec::Watch(Box::new(WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            window_secs: 1,
            realtime: false,
            settle_secs: 0,
            exit_on_batch: true,
            timeout_secs: Some(5),
            ..WatchSpec::default()
        }));

        match run_direct_subscription(
            spec,
            None,
            mock,
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
        ) {
            MuxResponse::Digest(batch) => {
                assert_eq!(batch.events.len(), 1);
                assert_eq!(batch.window_end_cursor, "seq_3");
            }
            other => panic!("expected Digest on window flush, got {other:?}"),
        }
    }

    #[test]
    fn disconnect_during_settle_window_still_flushes_collected_events() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(10, "d-10", "success")),
            }),
            MockAction::Disconnect,
        ]);

        let spec = SubscriptionSpec::Watch(Box::new(WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            realtime: true,
            settle_secs: 5,
            exit_on_batch: true,
            timeout_secs: Some(10),
            ..WatchSpec::default()
        }));

        let resp = run_direct_subscription(
            spec,
            None,
            mock,
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
        );

        match resp {
            MuxResponse::Digest(batch) => {
                assert_eq!(batch.events.len(), 1);
                assert_eq!(batch.events[0].delivery_id, "d-10");
                assert_eq!(batch.window_end_cursor, "seq_10");
            }
            other => panic!("expected flushed DigestBatch on settle disconnect, got {other:?}"),
        }
    }

    #[test]
    fn silent_peer_triggers_reconnect_and_resync() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![MockAction::Sleep(Duration::from_millis(200))]);
        mock.push_connection_script(vec![MockAction::Frame(GatewayServerFrame::Event {
            cursor: None,
            interest_id: None,
            suppressed_count: None,
            event: Box::new(make_check_event(20, "d-20", "success")),
        })]);

        let spec = SubscriptionSpec::Wait(Box::new(WaitSpec {
            target: WaitTarget::Pr(PrMode::Ci),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            timeout_secs: 5,
            ..WaitSpec::default()
        }));

        let resp = run_direct_subscription(
            spec,
            None,
            mock.clone(),
            MuxConfig {
                silent_peer_drop: Duration::from_millis(50),
                poll_interval: Duration::from_millis(10),
                reconnect_backoff_base: Duration::from_millis(10),
                ..MuxConfig::default()
            },
        );

        match resp {
            MuxResponse::Verdict(v) => assert_eq!(v.verdict, Verdict::Green),
            other => panic!("expected Green after reconnect, got {other:?}"),
        }
        assert!(mock.total_connections() >= 2);
    }

    #[test]
    fn refuses_second_daemon_on_live_socket_and_rejects_dangling_symlink() {
        let _guard = daemon_test_guard();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");
        let mock = Arc::new(MockUpstreamConnector::new());

        let d1 = MuxDaemon::start(sock.clone(), mock.clone(), MuxConfig::default(), None)
            .expect("first daemon");
        let err = MuxDaemon::start(sock.clone(), mock.clone(), MuxConfig::default(), None)
            .err()
            .expect("second daemon must fail");
        assert!(matches!(err, MuxError::AlreadyRunning(_)));
        let _ = d1.stop();

        let dangling = dir.path().join("run").join("dangling.sock");
        std::os::unix::fs::symlink(dir.path().join("nonexistent"), &dangling).expect("symlink");
        let resp = subscribe_with_fallback(
            &dangling,
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                repo: "owner/repo".to_owned(),
                timeout_secs: 1,
                ..WaitSpec::default()
            })),
            None,
            false,
            mock,
            MuxConfig::default(),
        );
        match resp {
            MuxResponse::Verdict(v) => {
                assert_eq!(v.verdict, Verdict::Unavailable);
                assert!(v.reason.unwrap_or_default().contains("symlink"));
            }
            other => panic!("expected Unavailable for dangling symlink, got {other:?}"),
        }
    }

    #[test]
    fn build_wire_wait_target_handles_edge_cases_and_modifiers() {
        let glob_event = WaitSpec {
            target: WaitTarget::Event,
            event_key: Some("pull_request.*".to_owned()),
            ..WaitSpec::default()
        };
        assert!(build_wire_wait_target(&glob_event).is_none());

        let concrete_event = WaitSpec {
            target: WaitTarget::Event,
            event_key: Some("release.published".to_owned()),
            ..WaitSpec::default()
        };
        match build_wire_wait_target(&concrete_event) {
            Some(WireWaitTarget::Event {
                event_type, action, ..
            }) => {
                assert_eq!(event_type, "release");
                assert_eq!(action.as_deref(), Some("published"));
            }
            other => panic!("expected split Event target, got {other:?}"),
        }

        let mixed_labels = WaitSpec {
            target: WaitTarget::Pr(PrMode::Label),
            pr_numbers: vec![42],
            added: vec!["ready".to_owned()],
            removed: vec!["wip".to_owned()],
            ..WaitSpec::default()
        };
        assert!(build_wire_wait_target(&mixed_labels).is_none());

        let multi_added = WaitSpec {
            target: WaitTarget::Pr(PrMode::Label),
            pr_numbers: vec![42],
            added: vec!["a".to_owned(), "b".to_owned()],
            ..WaitSpec::default()
        };
        match build_wire_wait_target(&multi_added) {
            Some(WireWaitTarget::PrLabel {
                label,
                labels,
                mode,
                ..
            }) => {
                assert_eq!(label, "a");
                assert_eq!(labels, Some(vec!["a".to_owned(), "b".to_owned()]));
                assert_eq!(mode.as_deref(), Some("present"));
            }
            other => panic!("expected multi PrLabel target, got {other:?}"),
        }

        let issue_assigned = WaitSpec {
            target: WaitTarget::Issue(IssueEventMode::Assigned),
            issue_number: Some(7),
            reviewer: Some("alice".to_owned()),
            ..WaitSpec::default()
        };
        match build_wire_wait_target(&issue_assigned) {
            Some(WireWaitTarget::Issue { mode, assignee, .. }) => {
                assert_eq!(mode.as_deref(), Some("assigned"));
                assert_eq!(assignee.as_deref(), Some("alice"));
            }
            other => panic!("expected Issue assigned target, got {other:?}"),
        }

        let issue_removed_label = WaitSpec {
            target: WaitTarget::Issue(IssueEventMode::Label),
            issue_number: Some(7),
            removed: vec!["triage".to_owned(), "wip".to_owned()],
            ..WaitSpec::default()
        };
        match build_wire_wait_target(&issue_removed_label) {
            Some(WireWaitTarget::Issue {
                mode,
                label,
                labels,
                label_mode,
                ..
            }) => {
                assert_eq!(mode.as_deref(), Some("label"));
                assert_eq!(label.as_deref(), Some("triage"));
                assert_eq!(labels, Some(vec!["triage".to_owned(), "wip".to_owned()]));
                assert_eq!(label_mode.as_deref(), Some("absent"));
            }
            other => panic!("expected Issue removed label target, got {other:?}"),
        }

        match build_wire_wait_target(&WaitSpec {
            target: WaitTarget::Pr(PrMode::Ready),
            pr_numbers: vec![42, 43],
            allow_threads: true,
            head: Some("abc123".to_owned()),
            follow_head: true,
            until: CiUntil::Complete,
            fail_fast: true,
            ..WaitSpec::default()
        }) {
            Some(WireWaitTarget::PrReady {
                pr_number,
                pr_numbers,
                allow_threads,
                head_sha,
                follow_head,
                until,
                fail_fast,
                ..
            }) => {
                assert_eq!(pr_number, 42);
                assert_eq!(pr_numbers, Some(vec![42, 43]));
                assert_eq!(allow_threads, Some(true));
                assert_eq!(head_sha.as_deref(), Some("abc123"));
                assert_eq!(follow_head, Some(true));
                assert_eq!(until.as_deref(), Some("complete"));
                assert_eq!(fail_fast, Some(true));
            }
            other => panic!("expected extended PrReady target, got {other:?}"),
        }

        match build_wire_wait_target(&WaitSpec {
            target: WaitTarget::Pr(PrMode::Ci),
            pr_numbers: vec![42],
            head: Some("abc".to_owned()),
            until: CiUntil::Complete,
            fail_fast: true,
            ..WaitSpec::default()
        }) {
            Some(WireWaitTarget::PrCi {
                head_sha,
                until,
                fail_fast,
                ..
            }) => {
                assert_eq!(head_sha.as_deref(), Some("abc"));
                assert_eq!(until.as_deref(), Some("complete"));
                assert_eq!(fail_fast, Some(true));
            }
            other => panic!("expected extended PrCi target, got {other:?}"),
        }

        match build_wire_wait_target(&WaitSpec {
            target: WaitTarget::Pr(PrMode::Quiet),
            pr_numbers: vec![42],
            head: Some("abc".to_owned()),
            quiet: vec![wfg_proto::QuietReq {
                stream: wfg_proto::QuietStream::Review,
                seconds: 120,
            }],
            exclude_author: vec!["dependabot[bot]".to_owned()],
            ..WaitSpec::default()
        }) {
            Some(WireWaitTarget::PrQuiet {
                pr_number,
                head_sha,
                quiet,
                exclude_author,
                ..
            }) => {
                assert_eq!(pr_number, 42);
                assert_eq!(head_sha.as_deref(), Some("abc"));
                assert_eq!(quiet.len(), 1);
                assert_eq!(exclude_author, Some(vec!["dependabot[bot]".to_owned()]));
            }
            other => panic!("expected PrQuiet target, got {other:?}"),
        }

        match build_wire_wait_target(&WaitSpec {
            target: WaitTarget::Run,
            run_id: Some(99),
            attempt: Some(2),
            ..WaitSpec::default()
        }) {
            Some(WireWaitTarget::Run {
                run_id,
                run_attempt,
                ..
            }) => {
                assert_eq!(run_id, Some(99));
                assert_eq!(run_attempt, Some(2));
            }
            other => panic!("expected Run target with run_attempt, got {other:?}"),
        }

        match build_wire_wait_target(&WaitSpec {
            target: WaitTarget::Deploy,
            environment: None,
            sha: Some("deadbeef".to_owned()),
            ..WaitSpec::default()
        }) {
            Some(WireWaitTarget::Deploy {
                environment,
                head_sha,
                ..
            }) => {
                assert_eq!(environment, None);
                assert_eq!(head_sha.as_deref(), Some("deadbeef"));
            }
            other => panic!("expected Deploy target without environment, got {other:?}"),
        }
    }

    #[test]
    fn armed_frame_seeds_latest_cursor_when_waiter_has_none() {
        let mock = Arc::new(MockUpstreamConnector::new());
        let mut engine = MuxEngine::new(MuxConfig::default(), mock, "test".to_owned());
        let (tx, _rx) = mpsc::channel();
        engine.add_waiter(
            "w1".to_owned(),
            SubscriptionSpec::Watch(Box::new(WatchSpec {
                repo: "owner/repo".to_owned(),
                ..WatchSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx),
        );
        let (tx2, _rx2) = mpsc::channel();
        engine.add_waiter(
            "w2".to_owned(),
            SubscriptionSpec::Watch(Box::new(WatchSpec {
                repo: "owner/repo".to_owned(),
                since: Some("seq_2".to_owned()),
                ..WatchSpec::default()
            })),
            Some("seq_2".to_owned()),
            ReplyChannel::Direct(tx2),
        );

        let should_rotate = engine.handle_server_frame_for_owner(
            "owner",
            GatewayServerFrame::Armed {
                socket_id: "s1".to_owned(),
                interest_ids: vec!["w1".to_owned(), "w2".to_owned()],
                latest_cursor: "seq_17".to_owned(),
                rotate_after_ms: 1000,
                max_age_ms: 2000,
                gap_detected: false,
            },
        );
        assert!(!should_rotate);
        assert_eq!(engine.waiters[0].latest_seq, Some(17));
        assert_eq!(engine.waiters[1].latest_seq, Some(2));
    }

    #[test]
    fn rotation_closes_replacement_when_last_waiter_exits_during_drain() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![MockAction::Frame(GatewayServerFrame::Event {
            cursor: None,
            interest_id: None,
            suppressed_count: None,
            event: Box::new(make_check_event(1, "d-1", "success")),
        })]);
        mock.push_connection_script(vec![]);

        let mut engine = MuxEngine::new(MuxConfig::default(), mock.clone(), "test".to_owned());
        let (tx, rx) = mpsc::channel();
        engine.add_waiter(
            "w1".to_owned(),
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                target: WaitTarget::Pr(PrMode::Ci),
                repo: "owner/repo".to_owned(),
                pr_numbers: vec![42],
                timeout_secs: 5,
                ..WaitSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx),
        );
        engine
            .ensure_primary_for_owner("owner")
            .expect("open primary");
        engine
            .rotate_make_before_break_for_owner("owner")
            .expect("rotate drains terminal frame");

        assert!(matches!(rx.try_recv(), Ok(MuxResponse::Verdict(_))));
        assert!(engine.waiters.is_empty());
        assert!(engine.primaries.is_empty());
        assert_eq!(mock.total_connections(), 2);
        assert_eq!(mock.closed_connections(), 2);
    }

    #[test]
    fn shares_one_ws_per_owner_and_isolates_multiple_owners() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![]);
        mock.push_connection_script(vec![]);

        let mut engine = MuxEngine::new(MuxConfig::default(), mock.clone(), "test".to_owned());
        let (tx_a1, rx_a1) = mpsc::channel();
        let (tx_a2, rx_a2) = mpsc::channel();
        let (tx_b1, rx_b1) = mpsc::channel();

        engine.add_waiter(
            "a1".to_owned(),
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                target: WaitTarget::Pr(PrMode::Ci),
                repo: "Acme/alpha".to_owned(),
                pr_numbers: vec![1],
                timeout_secs: 5,
                ..WaitSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx_a1),
        );
        engine.add_waiter(
            "a2".to_owned(),
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                target: WaitTarget::Pr(PrMode::Ci),
                repo: "acme/beta".to_owned(),
                pr_numbers: vec![2],
                timeout_secs: 5,
                ..WaitSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx_a2),
        );
        engine.add_waiter(
            "b1".to_owned(),
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                target: WaitTarget::Pr(PrMode::Ci),
                repo: "Other/gamma".to_owned(),
                pr_numbers: vec![3],
                timeout_secs: 5,
                ..WaitSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx_b1),
        );

        engine.step_io();
        assert_eq!(mock.total_connections(), 2);
        assert_eq!(
            mock.connected_owners(),
            vec![Some("acme".to_owned()), Some("other".to_owned())]
        );

        // acme connection receives only acme/* interests; other connection receives only other/*.
        let acme_sync = mock.sent_frames_for(0);
        match acme_sync.last() {
            Some(GatewayClientFrame::SyncInterests { interests }) => {
                let repos: Vec<&str> = interests.iter().map(|i| i.repo.as_str()).collect();
                assert_eq!(repos, vec!["Acme/alpha", "acme/beta"]);
            }
            other => panic!("expected SyncInterests for acme, got {other:?}"),
        }
        let other_sync = mock.sent_frames_for(1);
        match other_sync.last() {
            Some(GatewayClientFrame::SyncInterests { interests }) => {
                let repos: Vec<&str> = interests.iter().map(|i| i.repo.as_str()).collect();
                assert_eq!(repos, vec!["Other/gamma"]);
            }
            other => panic!("expected SyncInterests for other, got {other:?}"),
        }

        // Completing the sole waiter on `other` closes its socket immediately while `acme` stays open.
        let mut gamma_evt = make_check_event(1, "d-gamma", "success");
        gamma_evt.repo = "other/gamma".to_owned();
        gamma_evt.pr_numbers = vec![3];
        engine.handle_server_frame_for_owner(
            "other",
            GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(gamma_evt),
            },
        );
        assert!(matches!(rx_b1.try_recv(), Ok(MuxResponse::Verdict(_))));
        assert_eq!(mock.closed_connections(), 1);
        assert!(engine.stats().primary_connected);
        assert!(!engine.primaries.contains_key("other"));
        assert!(engine.primaries.contains_key("acme"));

        // Completing both `acme` waiters closes the shared `acme` socket.
        let mut alpha_evt = make_check_event(2, "d-alpha", "success");
        alpha_evt.repo = "acme/alpha".to_owned();
        alpha_evt.pr_numbers = vec![1];
        engine.handle_server_frame_for_owner(
            "acme",
            GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(alpha_evt),
            },
        );
        assert!(matches!(rx_a1.try_recv(), Ok(MuxResponse::Verdict(_))));
        assert_eq!(mock.closed_connections(), 1);
        assert!(engine.primaries.contains_key("acme"));

        let mut beta_evt = make_check_event(3, "d-beta", "success");
        beta_evt.repo = "acme/beta".to_owned();
        beta_evt.pr_numbers = vec![2];
        engine.handle_server_frame_for_owner(
            "acme",
            GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(beta_evt),
            },
        );
        assert!(matches!(rx_a2.try_recv(), Ok(MuxResponse::Verdict(_))));
        assert_eq!(mock.closed_connections(), 2);
        assert!(!engine.stats().primary_connected);
        assert!(engine.primaries.is_empty());
    }

    #[test]
    fn auth_failed_1008_terminates_immediately_without_reconnecting() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                cursor: None,
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(1, "d-buf-1", "success")),
            }),
            MockAction::AuthFailed("key_revoked".to_owned()),
        ]);

        let spec = SubscriptionSpec::Watch(Box::new(WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            realtime: true,
            settle_secs: 5,
            exit_on_batch: false,
            timeout_secs: Some(10),
            ..WatchSpec::default()
        }));

        let mut responses = Vec::new();
        run_direct_subscription_with_callback(
            spec,
            None,
            mock.clone(),
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                reconnect_backoff_base: Duration::from_millis(10),
                ..MuxConfig::default()
            },
            |resp| responses.push(resp),
        );
        assert_eq!(
            mock.total_connections(),
            1,
            "must not reconnect on AuthFailed"
        );
        assert!(
            matches!(responses.as_slice(), [MuxResponse::Digest(_)]),
            "expected flushed Digest batch and immediate exit, got {responses:?}"
        );

        let mock2 = Arc::new(MockUpstreamConnector::new());
        mock2.push_connection_script(vec![MockAction::AuthFailed("key_revoked".to_owned())]);
        let wait_resp = run_direct_subscription(
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                target: WaitTarget::Pr(PrMode::Ci),
                repo: "owner/repo".to_owned(),
                pr_numbers: vec![42],
                timeout_secs: 5,
                ..WaitSpec::default()
            })),
            None,
            mock2.clone(),
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
        );
        assert_eq!(mock2.total_connections(), 1);
        match wait_resp {
            MuxResponse::Verdict(v) => {
                assert_eq!(v.verdict, Verdict::Unavailable);
                assert!(v.reason.unwrap_or_default().contains("key_revoked"));
            }
            other => panic!("expected Unavailable verdict, got {other:?}"),
        }
    }

    #[test]
    fn rotation_resyncs_replacement_when_waiter_completes_during_overlap_drain() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![MockAction::Frame(GatewayServerFrame::Event {
            cursor: None,
            interest_id: None,
            suppressed_count: None,
            event: Box::new(make_check_event(1, "d-alpha", "success")),
        })]);
        mock.push_connection_script(vec![]);

        let mut engine = MuxEngine::new(MuxConfig::default(), mock.clone(), "test".to_owned());
        let (tx1, rx1) = mpsc::channel();
        let (tx2, _rx2) = mpsc::channel();
        engine.add_waiter(
            "w1".to_owned(),
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                target: WaitTarget::Pr(PrMode::Ci),
                repo: "owner/repo".to_owned(),
                pr_numbers: vec![42],
                timeout_secs: 5,
                ..WaitSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx1),
        );
        engine.add_waiter(
            "w2".to_owned(),
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                target: WaitTarget::Pr(PrMode::Ci),
                repo: "owner/other".to_owned(),
                pr_numbers: vec![7],
                timeout_secs: 5,
                ..WaitSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx2),
        );

        engine
            .ensure_primary_for_owner("owner")
            .expect("open primary");
        engine
            .rotate_make_before_break_for_owner("owner")
            .expect("rotate");

        assert!(matches!(rx1.try_recv(), Ok(MuxResponse::Verdict(_))));
        assert_eq!(engine.waiters.len(), 1);
        let replacement_frames = mock.sent_frames_for(1);
        assert!(
            replacement_frames.len() >= 2,
            "expected initial + updated SyncInterests on replacement, got {replacement_frames:?}"
        );
        match replacement_frames.last() {
            Some(GatewayClientFrame::SyncInterests { interests }) => {
                let ids: Vec<&str> = interests.iter().map(|i| i.id.as_str()).collect();
                assert_eq!(ids, vec!["w2"]);
            }
            other => panic!("expected updated SyncInterests, got {other:?}"),
        }
    }

    #[test]
    fn step_io_sleeps_during_reconnect_backoff_instead_of_busy_spinning() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.set_fail_next_connects(1);
        let mut engine = MuxEngine::new(
            MuxConfig {
                poll_interval: Duration::from_millis(40),
                reconnect_backoff_base: Duration::from_secs(5),
                ..MuxConfig::default()
            },
            mock,
            "test".to_owned(),
        );
        let (tx, _rx) = mpsc::channel();
        engine.add_waiter(
            "w1".to_owned(),
            SubscriptionSpec::Wait(Box::new(WaitSpec {
                target: WaitTarget::Pr(PrMode::Ci),
                repo: "owner/repo".to_owned(),
                pr_numbers: vec![1],
                timeout_secs: 5,
                ..WaitSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx),
        );
        engine.step_io(); // fails connect and enters backoff
        let started = Instant::now();
        engine.step_io(); // must sleep rather than busy-spinning
        assert!(
            started.elapsed() >= Duration::from_millis(30),
            "expected backoff sleep >= 30ms, got {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn realtime_event_suppressed_count_flows_to_digest_and_dedupes() {
        let mock = Arc::new(MockUpstreamConnector::new());
        let mut engine = MuxEngine::new(MuxConfig::default(), mock, "test".to_owned());
        let (tx, rx) = mpsc::channel();
        engine.add_waiter(
            "w-rt".to_owned(),
            SubscriptionSpec::Watch(Box::new(WatchSpec {
                repo: "owner/repo".to_owned(),
                prs: vec![42],
                realtime: true,
                settle_secs: 60,
                exit_on_batch: true,
                timeout_secs: Some(5),
                ..WatchSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx),
        );

        let evt = make_check_event(1, "d-sup-1", "success");
        engine.handle_server_frame_for_owner(
            "owner",
            GatewayServerFrame::Event {
                cursor: Some("seq_1".to_owned()),
                interest_id: Some("w-rt".to_owned()),
                suppressed_count: Some(2),
                event: Box::new(evt.clone()),
            },
        );
        // Duplicate delivery_id with suppressed_count must NOT double-count.
        engine.handle_server_frame_for_owner(
            "owner",
            GatewayServerFrame::Event {
                cursor: Some("seq_1".to_owned()),
                interest_id: Some("w-rt".to_owned()),
                suppressed_count: Some(2),
                event: Box::new(evt),
            },
        );

        let resp = engine.waiters[0]
            .flush_collected_events()
            .expect("flushed digest");
        match resp {
            MuxResponse::Digest(batch) => {
                assert_eq!(batch.dropped_count, 2);
                assert_eq!(batch.events.len(), 1);
            }
            other => panic!("expected Digest, got {other:?}"),
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn digest_frame_folds_and_resets_accumulated_suppressed_count() {
        let mock = Arc::new(MockUpstreamConnector::new());
        let mut engine = MuxEngine::new(MuxConfig::default(), mock, "test".to_owned());
        let (tx, rx) = mpsc::channel();
        engine.add_waiter(
            "w-dig".to_owned(),
            SubscriptionSpec::Watch(Box::new(WatchSpec {
                repo: "owner/repo".to_owned(),
                prs: vec![42],
                realtime: true,
                settle_secs: 60,
                exit_on_batch: false,
                timeout_secs: Some(5),
                ..WatchSpec::default()
            })),
            None,
            ReplyChannel::Direct(tx),
        );
        engine.waiters[0].suppressed_count = 3;

        let batch1 = wfg_proto::DigestBatch {
            repo: "owner/repo".to_owned(),
            window_start_cursor: "seq_1".to_owned(),
            window_end_cursor: "seq_2".to_owned(),
            latest_head_sha: None,
            superseded_shas: Vec::new(),
            urgent: false,
            urgent_triggers: Vec::new(),
            morning_digest: false,
            dropped_count: 1,
            checks_summary: wfg_proto::ChecksSummary::default(),
            comment_summaries: Vec::new(),
            events: Vec::new(),
        };
        engine.handle_server_frame_for_owner(
            "owner",
            GatewayServerFrame::Digest {
                cursor: Some("seq_2".to_owned()),
                interest_id: Some("w-dig".to_owned()),
                digest: Box::new(batch1.clone()),
            },
        );

        let mut batch2 = batch1;
        batch2.window_start_cursor = "seq_2".to_owned();
        batch2.window_end_cursor = "seq_3".to_owned();
        batch2.dropped_count = 4;
        engine.handle_server_frame_for_owner(
            "owner",
            GatewayServerFrame::Digest {
                cursor: Some("seq_3".to_owned()),
                interest_id: Some("w-dig".to_owned()),
                digest: Box::new(batch2),
            },
        );

        match rx.try_recv().expect("first digest") {
            MuxResponse::Digest(b) => assert_eq!(b.dropped_count, 4),
            other => panic!("expected first Digest, got {other:?}"),
        }
        match rx.try_recv().expect("second digest") {
            MuxResponse::Digest(b) => assert_eq!(b.dropped_count, 4),
            other => panic!("expected second Digest, got {other:?}"),
        }
        assert_eq!(engine.waiters[0].suppressed_count, 0);
    }

    fn wait_for_active_waiters(sock: &Path, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match send_mux_request(sock, &MuxRequest::Status, Some(Duration::from_secs(1))) {
                Ok(MuxResponse::Status { active_waiters, .. }) if active_waiters == expected => {
                    return;
                }
                Ok(MuxResponse::Status { active_waiters, .. }) if Instant::now() >= deadline => {
                    panic!("expected active_waiters={expected}, got {active_waiters}");
                }
                Err(err) if Instant::now() >= deadline => {
                    panic!("status check failed waiting for active_waiters={expected}: {err}");
                }
                _ => thread::sleep(Duration::from_millis(10)),
            }
        }
    }

    struct ChannelUpstreamConn {
        _keepalive_tx: Option<Sender<GatewayServerFrame>>,
        rx: Receiver<GatewayServerFrame>,
    }

    impl UpstreamConnection for ChannelUpstreamConn {
        fn send_frame(&mut self, _frame: &GatewayClientFrame) -> Result<(), UpstreamError> {
            Ok(())
        }

        fn recv_frame(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<GatewayServerFrame>, UpstreamError> {
            match self.rx.recv_timeout(timeout) {
                Ok(frame) => Ok(Some(frame)),
                Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(UpstreamError::Disconnected(
                    "test channel closed".to_owned(),
                )),
            }
        }

        fn close(&mut self) {}
    }

    struct ChannelUpstreamConnector {
        rx: Mutex<Option<Receiver<GatewayServerFrame>>>,
    }

    impl ChannelUpstreamConnector {
        fn new() -> (Arc<Self>, Sender<GatewayServerFrame>) {
            let (tx, rx) = mpsc::channel();
            (
                Arc::new(Self {
                    rx: Mutex::new(Some(rx)),
                }),
                tx,
            )
        }
    }

    impl UpstreamConnector for ChannelUpstreamConnector {
        fn connect(&self) -> Result<Box<dyn UpstreamConnection>, UpstreamError> {
            if let Some(rx) = self.rx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                Ok(Box::new(ChannelUpstreamConn {
                    _keepalive_tx: None,
                    rx,
                }))
            } else {
                let (keepalive_tx, rx) = mpsc::channel();
                Ok(Box::new(ChannelUpstreamConn {
                    _keepalive_tx: Some(keepalive_tx),
                    rx,
                }))
            }
        }
    }

    fn daemon_test_guard() -> std::sync::MutexGuard<'static, ()> {
        static DAEMON_TEST_LOCK: Mutex<()> = Mutex::new(());
        DAEMON_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn poll_daemon_multiplexes_12_clients_with_isolated_responses_and_drop_cleanup() {
        let _guard = daemon_test_guard();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");
        let (connector, event_tx) = ChannelUpstreamConnector::new();

        let daemon = MuxDaemon::start(
            sock.clone(),
            connector,
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
            None,
        )
        .expect("start daemon");

        // 1. Subscribe all 12 clients first, then emit their isolated events and verify routing.
        let mut streams = Vec::new();
        for i in 1u64..=12 {
            let mut stream = UnixStream::connect(&sock).expect("connect");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("set_read_timeout");
            let req = MuxRequest::Subscribe {
                subscription: SubscriptionSpec::Wait(Box::new(WaitSpec {
                    target: WaitTarget::Pr(PrMode::Ci),
                    repo: format!("owner/repo-{i}"),
                    pr_numbers: vec![i],
                    timeout_secs: 5,
                    ..WaitSpec::default()
                })),
                since: None,
            };
            write_ipc_frame(&mut stream, &req, MAX_IPC_FRAME_BYTES).expect("write req");
            streams.push((i, stream));
        }
        wait_for_active_waiters(&sock, 12);

        for i in 1u64..=12 {
            let mut evt = make_check_event(i, &format!("d-iso-{i}"), "success");
            evt.repo = format!("owner/repo-{i}");
            evt.pr_numbers = vec![i];
            event_tx
                .send(GatewayServerFrame::Event {
                    cursor: Some(format!("seq_{i}")),
                    interest_id: None,
                    suppressed_count: None,
                    event: Box::new(evt),
                })
                .expect("send event");
        }

        for (i, stream) in streams {
            let mut reader = BufReader::new(stream);
            let resp = read_ipc_frame::<MuxResponse, _>(&mut reader, MAX_IPC_FRAME_BYTES)
                .expect("read resp")
                .expect("non-empty resp");
            match resp {
                MuxResponse::Verdict(v) => {
                    assert_eq!(v.repo, format!("owner/repo-{i}"));
                    assert_eq!(v.verdict, Verdict::Green);
                }
                other => panic!("client {i} expected Green Verdict, got {other:?}"),
            }
        }
        wait_for_active_waiters(&sock, 0);

        // 2. Subscribe 12 long-lived clients, then abruptly drop half and then all.
        let mut live = Vec::new();
        for i in 1u64..=12 {
            let mut stream = UnixStream::connect(&sock).expect("connect live");
            let req = MuxRequest::Subscribe {
                subscription: SubscriptionSpec::Wait(Box::new(WaitSpec {
                    target: WaitTarget::Pr(PrMode::Ci),
                    repo: format!("owner/hold-{i}"),
                    pr_numbers: vec![i],
                    timeout_secs: 30,
                    ..WaitSpec::default()
                })),
                since: None,
            };
            write_ipc_frame(&mut stream, &req, MAX_IPC_FRAME_BYTES).expect("write live req");
            live.push(stream);
        }
        wait_for_active_waiters(&sock, 12);

        live.truncate(6);
        wait_for_active_waiters(&sock, 6);

        live.clear();
        wait_for_active_waiters(&sock, 0);

        let _ = daemon.stop();
    }

    #[test]
    fn poll_daemon_stalled_client_does_not_block_siblings_and_times_out() {
        let _guard = daemon_test_guard();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![MockAction::Frame(GatewayServerFrame::Event {
            cursor: Some("seq_1".to_owned()),
            interest_id: None,
            suppressed_count: None,
            event: Box::new(make_check_event(1, "d-sib", "success")),
        })]);

        let daemon = MuxDaemon::start(
            sock.clone(),
            mock,
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                client_read_timeout: Duration::from_millis(150),
                ..MuxConfig::default()
            },
            None,
        )
        .expect("start daemon");

        // Connect a stalled client that writes partial bytes without newline.
        let mut stalled = UnixStream::connect(&sock).expect("connect stalled");
        stalled
            .write_all(b"{\"type\":\"ping\"")
            .expect("write partial");
        stalled
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");

        // Sibling Ping, Status, and Subscribe must all succeed immediately.
        let start = Instant::now();
        match send_mux_request(&sock, &MuxRequest::Ping, Some(Duration::from_secs(1)))
            .expect("sibling ping")
        {
            MuxResponse::Pong { .. } => {}
            other => panic!("expected Pong, got {other:?}"),
        }
        match send_mux_request(&sock, &MuxRequest::Status, Some(Duration::from_secs(1)))
            .expect("sibling status")
        {
            MuxResponse::Status { .. } => {}
            other => panic!("expected Status, got {other:?}"),
        }
        let sib_resp = send_mux_request(
            &sock,
            &MuxRequest::Subscribe {
                subscription: SubscriptionSpec::Wait(Box::new(WaitSpec {
                    target: WaitTarget::Pr(PrMode::Ci),
                    repo: "owner/repo".to_owned(),
                    pr_numbers: vec![42],
                    timeout_secs: 5,
                    ..WaitSpec::default()
                })),
                since: None,
            },
            Some(Duration::from_secs(2)),
        )
        .expect("sibling subscribe");
        assert!(matches!(sib_resp, MuxResponse::Verdict(_)));
        assert!(
            start.elapsed() < Duration::from_millis(120),
            "siblings blocked by stalled client: {:?}",
            start.elapsed()
        );

        // Stalled client must be closed after client_read_timeout.
        let mut buf = [0u8; 16];
        let n = stalled.read(&mut buf).expect("read eof from stalled");
        assert_eq!(n, 0, "expected stalled client socket to close on timeout");

        let _ = daemon.stop();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn poll_daemon_holds_one_fd_per_waiter() {
        let _guard = daemon_test_guard();
        fn count_unix_socket_fds() -> usize {
            let mut count = 0;
            for entry in fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
                let Ok(entry) = entry else { continue };
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let Ok(fd) = name.parse::<RawFd>() else {
                    continue;
                };
                let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                if unsafe { libc::getsockname(fd, (&raw mut addr).cast(), &raw mut len) } == 0
                    && i32::from(addr.sun_family) == libc::AF_UNIX
                {
                    count += 1;
                }
            }
            count
        }

        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");
        let mock = Arc::new(MockUpstreamConnector::new());
        let daemon = MuxDaemon::start(
            sock.clone(),
            mock,
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
            None,
        )
        .expect("start daemon");

        // Warm up with a ping so listener & wakeup pipe are already initialized.
        let _ = send_mux_request(&sock, &MuxRequest::Ping, Some(Duration::from_secs(1)))
            .expect("warmup ping");
        let before = count_unix_socket_fds();

        let mut clients = Vec::new();
        for i in 1u64..=12 {
            let mut stream = UnixStream::connect(&sock).expect("connect fd client");
            let req = MuxRequest::Subscribe {
                subscription: SubscriptionSpec::Wait(Box::new(WaitSpec {
                    target: WaitTarget::Pr(PrMode::Ci),
                    repo: format!("owner/fd-{i}"),
                    pr_numbers: vec![i],
                    timeout_secs: 30,
                    ..WaitSpec::default()
                })),
                since: None,
            };
            write_ipc_frame(&mut stream, &req, MAX_IPC_FRAME_BYTES).expect("write fd req");
            clients.push(stream);
        }
        wait_for_active_waiters(&sock, 12);

        let during = count_unix_socket_fds();
        let delta = during.saturating_sub(before);
        // 12 client-side sockets + 12 daemon-side sockets = 24 AF_UNIX FDs total; allow a small
        // margin (<= 27) for any concurrent transient socket activity.
        assert!(
            delta <= 27,
            "expected <= 27 net AF_UNIX FDs for 12 active waiters (12 client + 12 daemon = 24), got delta={delta} (before={before}, during={during})"
        );

        drop(clients);
        wait_for_active_waiters(&sock, 0);
        let _ = daemon.stop();
    }

    #[test]
    fn poll_daemon_closes_streaming_watch_socket_after_flushed_digest_on_waiter_drop() {
        let _guard = daemon_test_guard();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");
        let (connector, event_tx) = ChannelUpstreamConnector::new();

        let daemon = MuxDaemon::start(
            sock.clone(),
            connector,
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
            None,
        )
        .expect("start daemon");

        let mut stream = UnixStream::connect(&sock).expect("connect watch client");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set_read_timeout");
        let req = MuxRequest::Subscribe {
            subscription: SubscriptionSpec::Watch(Box::new(WatchSpec {
                repo: "owner/repo".to_owned(),
                prs: vec![42],
                realtime: true,
                settle_secs: 60,
                exit_on_batch: false,
                timeout_secs: Some(30),
                ..WatchSpec::default()
            })),
            since: None,
        };
        write_ipc_frame(&mut stream, &req, MAX_IPC_FRAME_BYTES).expect("write watch req");
        wait_for_active_waiters(&sock, 1);

        // Buffer one event inside the streaming watch waiter, then terminate it via Error frame.
        event_tx
            .send(GatewayServerFrame::Event {
                cursor: Some("seq_1".to_owned()),
                interest_id: None,
                suppressed_count: None,
                event: Box::new(make_check_event(1, "d-stream-buf", "success")),
            })
            .expect("send buffered event");
        event_tx
            .send(GatewayServerFrame::Error {
                interest_id: None,
                code: wfg_proto::ServerErrorCode(ExitCode::Unavailable.as_u8()),
                message: "upstream terminated".to_owned(),
            })
            .expect("send error frame");

        let mut reader = BufReader::new(stream);
        let resp = read_ipc_frame::<MuxResponse, _>(&mut reader, MAX_IPC_FRAME_BYTES)
            .expect("read flushed digest")
            .expect("non-empty digest");
        match resp {
            MuxResponse::Digest(batch) => {
                assert_eq!(batch.events.len(), 1);
            }
            other => panic!("expected flushed Digest batch, got {other:?}"),
        }

        // After ReplyChannel drops with the waiter, the daemon must close the socket cleanly (EOF).
        let mut eof_buf = [0u8; 16];
        let n = reader.read(&mut eof_buf).expect("read eof after digest");
        assert_eq!(
            n, 0,
            "expected EOF immediately after flushed Digest when waiter dropped"
        );
        wait_for_active_waiters(&sock, 0);

        let _ = daemon.stop();
    }

    #[test]
    fn poll_daemon_answers_half_closed_status_client() {
        let _guard = daemon_test_guard();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");
        let mock = Arc::new(MockUpstreamConnector::new());

        let daemon = MuxDaemon::start(
            sock.clone(),
            mock,
            MuxConfig {
                poll_interval: Duration::from_millis(10),
                ..MuxConfig::default()
            },
            None,
        )
        .expect("start daemon");

        let mut stream = UnixStream::connect(&sock).expect("connect status client");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set_read_timeout");
        write_ipc_frame(&mut stream, &MuxRequest::Status, MAX_IPC_FRAME_BYTES)
            .expect("write status req");
        stream
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");

        let mut reader = BufReader::new(stream);
        let resp = read_ipc_frame::<MuxResponse, _>(&mut reader, MAX_IPC_FRAME_BYTES)
            .expect("read status resp")
            .expect("non-empty status resp");
        match resp {
            MuxResponse::Status { active_waiters, .. } => assert_eq!(active_waiters, 0),
            other => panic!("expected Status response, got {other:?}"),
        }

        let _ = daemon.stop();
    }
}
