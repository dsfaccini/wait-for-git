use std::collections::{HashSet, VecDeque};
use std::io::BufReader;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wfg_proto::eval::{
    build_digest_batch, evaluate_wait_event, event_matches_watch, is_urgent_event,
};
use wfg_proto::parse::format_cursor;
use wfg_proto::{
    ExitCode, GatewayClientFrame, GatewayServerFrame, InterestEntry, MAX_IPC_FRAME_BYTES,
    MuxRequest, MuxResponse, SubscriptionSpec, Verdict, VerdictOutput, WfgEvent, read_ipc_frame,
    write_ipc_frame,
};

use crate::MuxError;
use crate::security::{
    prepare_bind_socket, set_socket_permissions_0600, verify_secure_dir, verify_socket_file,
};
use crate::transport::{UpstreamConnection, UpstreamConnector, UpstreamError};

pub const DEFAULT_ROTATE_SECS: u64 = 3000;
pub const SILENT_PEER_DROP_SECS: u64 = 75;
pub const DEFAULT_DEDUP_CAPACITY: usize = 4096;

#[derive(Debug, Clone)]
pub struct MuxConfig {
    pub rotate_after: Duration,
    pub silent_peer_drop: Duration,
    pub dedup_capacity: usize,
    pub heartbeat_interval: Duration,
    pub poll_interval: Duration,
    pub max_reconnect_attempts: u32,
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
    cursor: Option<String>,
    dedup: BoundedDedup,
    tx: Sender<MuxResponse>,
    deadline: Option<Instant>,
    settle_duration: Option<Duration>,
    last_match_at: Option<Instant>,
    collected_events: Vec<WfgEvent>,
    window_start_iso: String,
    urgent: bool,
}

impl WaiterState {
    fn is_watch(&self) -> bool {
        matches!(self.subscription, SubscriptionSpec::Watch(_))
    }

    fn flush_collected_events(&mut self) -> Option<MuxResponse> {
        if self.collected_events.is_empty() {
            return None;
        }
        let events = std::mem::take(&mut self.collected_events);
        let now_iso = current_rfc3339_secs();
        let batch = build_digest_batch(
            self.subscription.repo(),
            self.cursor.clone(),
            &self.window_start_iso,
            &now_iso,
            events,
            self.urgent,
            0,
        );
        self.cursor = Some(batch.next_cursor.clone());
        Some(MuxResponse::Digest(Box::new(batch)))
    }
}

enum EngineCommand {
    Subscribe {
        subscription: SubscriptionSpec,
        since: Option<String>,
        reply: Sender<MuxResponse>,
    },
    Status {
        reply: Sender<MuxResponse>,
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

struct MuxEngine {
    config: MuxConfig,
    connector: Arc<dyn UpstreamConnector>,
    started_at: Instant,
    primary: Option<Box<dyn UpstreamConnection>>,
    primary_opened_at: Option<Instant>,
    last_primary_activity: Option<Instant>,
    last_heartbeat_at: Option<Instant>,
    rotation_count: u64,
    reconnect_count: u64,
    consecutive_connect_failures: u32,
    next_waiter_id: u64,
    waiters: Vec<WaiterState>,
    socket_path: String,
}

impl MuxEngine {
    fn new(config: MuxConfig, connector: Arc<dyn UpstreamConnector>, socket_path: String) -> Self {
        Self {
            config,
            connector,
            started_at: Instant::now(),
            primary: None,
            primary_opened_at: None,
            last_primary_activity: None,
            last_heartbeat_at: None,
            rotation_count: 0,
            reconnect_count: 0,
            consecutive_connect_failures: 0,
            next_waiter_id: 1,
            waiters: Vec::new(),
            socket_path,
        }
    }

    fn stats(&self) -> MuxStats {
        MuxStats {
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_waiters: self.waiters.len(),
            primary_connected: self.primary.is_some(),
            rotation_count: self.rotation_count,
            reconnect_count: self.reconnect_count,
        }
    }

    fn interest_entries(&self) -> Vec<InterestEntry> {
        self.waiters
            .iter()
            .map(|w| InterestEntry {
                waiter_id: w.id.clone(),
                repo: w.subscription.repo().to_owned(),
                cursor: w.cursor.clone(),
                subscription: w.subscription.clone(),
            })
            .collect()
    }

    fn add_waiter(
        &mut self,
        subscription: SubscriptionSpec,
        since: Option<String>,
        tx: Sender<MuxResponse>,
    ) {
        let id = format!("w{}", self.next_waiter_id);
        self.next_waiter_id += 1;

        let initial_cursor = since.or_else(|| subscription.since().map(str::to_owned));
        let deadline = subscription
            .timeout_secs()
            .map(|secs| Instant::now() + Duration::from_secs(secs));
        let settle_duration = match &subscription {
            SubscriptionSpec::Watch(w) if w.realtime && w.settle_secs > 0 => {
                Some(Duration::from_secs(w.settle_secs))
            }
            SubscriptionSpec::Watch(w) if w.realtime && w.settle_secs == 0 => Some(Duration::ZERO),
            _ => None,
        };

        self.waiters.push(WaiterState {
            id,
            subscription,
            cursor: initial_cursor,
            dedup: BoundedDedup::new(self.config.dedup_capacity),
            tx,
            deadline,
            settle_duration,
            last_match_at: None,
            collected_events: Vec::new(),
            window_start_iso: current_rfc3339_secs(),
            urgent: false,
        });

        self.sync_interests_on_primary();
    }

    fn sync_interests_on_primary(&mut self) {
        if self.waiters.is_empty() {
            return;
        }
        let entries = self.interest_entries();
        if let Some(conn) = &mut self.primary
            && conn
                .send_frame(&GatewayClientFrame::SyncInterests { interests: entries })
                .is_err()
        {
            self.drop_primary();
        }
    }

    fn drop_primary(&mut self) {
        if let Some(mut old) = self.primary.take() {
            old.close();
        }
        self.primary_opened_at = None;
        self.last_primary_activity = None;
        self.last_heartbeat_at = None;
    }

    fn ensure_primary(&mut self) -> Result<(), UpstreamError> {
        if self.primary.is_some() || self.waiters.is_empty() {
            return Ok(());
        }
        let mut conn = match self.connector.connect() {
            Ok(c) => c,
            Err(err) => {
                self.consecutive_connect_failures =
                    self.consecutive_connect_failures.saturating_add(1);
                return Err(err);
            }
        };
        let entries = self.interest_entries();
        if let Err(err) = conn.send_frame(&GatewayClientFrame::SyncInterests { interests: entries })
        {
            conn.close();
            self.consecutive_connect_failures = self.consecutive_connect_failures.saturating_add(1);
            return Err(err);
        }
        let now = Instant::now();
        self.primary = Some(conn);
        self.primary_opened_at = Some(now);
        self.last_primary_activity = Some(now);
        self.last_heartbeat_at = Some(now);
        self.consecutive_connect_failures = 0;
        Ok(())
    }

    /// Perform make-before-break rotation: open replacement, sync interests,
    /// drain any trailing frames from the old primary (deduping `deliveryId`),
    /// promote replacement, and close old primary cleanly.
    fn rotate_make_before_break(&mut self) -> Result<(), UpstreamError> {
        let mut replacement = self.connector.connect()?;
        let entries = self.interest_entries();
        if let Err(err) =
            replacement.send_frame(&GatewayClientFrame::SyncInterests { interests: entries })
        {
            replacement.close();
            return Err(err);
        }

        // Briefly drain trailing frames from the old primary while replacement is live.
        if let Some(mut old) = self.primary.take() {
            for _ in 0..8 {
                match old.recv_frame(Duration::from_millis(5)) {
                    Ok(Some(frame)) => {
                        let _ = self.handle_server_frame(frame);
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            old.close();
        }

        let now = Instant::now();
        self.primary = Some(replacement);
        self.primary_opened_at = Some(now);
        self.last_primary_activity = Some(now);
        self.last_heartbeat_at = Some(now);
        self.rotation_count += 1;
        Ok(())
    }

    fn handle_disconnect_for_waiters(&mut self, err: &UpstreamError) {
        self.drop_primary();

        // Critical settle-window invariant: if >=1 matching event has already been
        // collected during a settle window, flush it with exit code 0 instead of Unavailable.
        let mut keep = Vec::new();
        let fatal_no_retry = matches!(err, UpstreamError::AuthFailed(_))
            || self.consecutive_connect_failures >= self.config.max_reconnect_attempts;

        for mut waiter in self.waiters.drain(..) {
            if !waiter.collected_events.is_empty() {
                if let Some(resp) = waiter.flush_collected_events() {
                    let _ = waiter.tx.send(resp);
                }
                continue;
            }
            if fatal_no_retry {
                let target = match &waiter.subscription {
                    SubscriptionSpec::Wait(w) => w.target_label(),
                    SubscriptionSpec::Watch(_) => "watch".to_owned(),
                };
                let out = VerdictOutput::simple(
                    Verdict::Unavailable,
                    waiter.subscription.repo(),
                    target,
                    Some(err.to_string()),
                );
                let _ = waiter.tx.send(MuxResponse::Verdict(Box::new(out)));
            } else {
                keep.push(waiter);
            }
        }
        self.waiters = keep;
        if !self.waiters.is_empty() {
            self.reconnect_count += 1;
        }
    }

    /// Returns `true` if the server asked us to rotate (`Rotate` frame / close code 4001).
    fn handle_server_frame(&mut self, frame: GatewayServerFrame) -> bool {
        self.last_primary_activity = Some(Instant::now());
        match frame {
            GatewayServerFrame::HeartbeatAck { .. } => false,
            GatewayServerFrame::Rotate { .. } => true,
            GatewayServerFrame::Error { code, message } => {
                let mut keep = Vec::new();
                for mut waiter in self.waiters.drain(..) {
                    if !waiter.collected_events.is_empty() {
                        if let Some(resp) = waiter.flush_collected_events() {
                            let _ = waiter.tx.send(resp);
                        }
                    } else {
                        let _ = waiter.tx.send(MuxResponse::Error {
                            code,
                            message: message.clone(),
                        });
                    }
                }
                keep.clear();
                self.waiters = keep;
                false
            }
            GatewayServerFrame::Verdict { waiter_id, verdict } => {
                let mut keep = Vec::new();
                for waiter in self.waiters.drain(..) {
                    let matches = waiter_id.as_deref().is_none_or(|id| id == waiter.id);
                    if matches {
                        let _ = waiter.tx.send(MuxResponse::Verdict(verdict.clone()));
                    } else {
                        keep.push(waiter);
                    }
                }
                self.waiters = keep;
                false
            }
            GatewayServerFrame::Digest { waiter_id, batch } => {
                let mut keep = Vec::new();
                for waiter in self.waiters.drain(..) {
                    let matches = waiter_id
                        .as_deref()
                        .map_or_else(|| waiter.is_watch(), |id| id == waiter.id);
                    if matches {
                        let _ = waiter.tx.send(MuxResponse::Digest(batch.clone()));
                    } else {
                        keep.push(waiter);
                    }
                }
                self.waiters = keep;
                false
            }
            GatewayServerFrame::Event { event } => {
                let evt = *event;
                let mut keep = Vec::new();
                for mut waiter in self.waiters.drain(..) {
                    if !waiter.dedup.insert(&evt.delivery_id) {
                        keep.push(waiter);
                        continue;
                    }
                    let cursor_str = format_cursor(evt.seq);
                    waiter.cursor = Some(cursor_str);

                    match &waiter.subscription {
                        SubscriptionSpec::Wait(spec) => {
                            if let Some(verdict) = evaluate_wait_event(spec, &evt) {
                                let _ = waiter.tx.send(MuxResponse::Verdict(Box::new(verdict)));
                            } else {
                                keep.push(waiter);
                            }
                        }
                        SubscriptionSpec::Watch(spec) => {
                            if !event_matches_watch(spec, &evt) {
                                keep.push(waiter);
                                continue;
                            }
                            let urgent = is_urgent_event(spec, &evt);
                            if urgent {
                                waiter.urgent = true;
                            }
                            waiter.collected_events.push(evt.clone());
                            waiter.last_match_at = Some(Instant::now());

                            let immediate = urgent
                                || waiter.settle_duration.is_some_and(|d| d == Duration::ZERO);
                            if immediate {
                                if let Some(resp) = waiter.flush_collected_events() {
                                    let _ = waiter.tx.send(resp);
                                }
                            } else {
                                keep.push(waiter);
                            }
                        }
                    }
                }
                self.waiters = keep;
                false
            }
        }
    }

    fn tick_timers(&mut self) {
        let now = Instant::now();
        let mut keep = Vec::new();
        for mut waiter in self.waiters.drain(..) {
            // Check settle timer expiration for real-time watch bursts.
            if let (Some(settle), Some(last_match)) = (waiter.settle_duration, waiter.last_match_at)
                && !waiter.collected_events.is_empty()
                && now.duration_since(last_match) >= settle
            {
                if let Some(resp) = waiter.flush_collected_events() {
                    let _ = waiter.tx.send(resp);
                }
                continue;
            }

            // Check waiter timeout deadline.
            if let Some(deadline) = waiter.deadline
                && now >= deadline
            {
                if !waiter.collected_events.is_empty() {
                    if let Some(resp) = waiter.flush_collected_events() {
                        let _ = waiter.tx.send(resp);
                    }
                } else {
                    let target = match &waiter.subscription {
                        SubscriptionSpec::Wait(w) => w.target_label(),
                        SubscriptionSpec::Watch(_) => "watch".to_owned(),
                    };
                    let out = VerdictOutput::simple(
                        Verdict::Timeout,
                        waiter.subscription.repo(),
                        target,
                        Some("deadline reached".to_owned()),
                    );
                    let _ = waiter.tx.send(MuxResponse::Verdict(Box::new(out)));
                }
                continue;
            }

            keep.push(waiter);
        }
        self.waiters = keep;

        if self.waiters.is_empty() {
            return;
        }

        // Silent peer detection.
        if self.primary.is_some()
            && let Some(last_act) = self.last_primary_activity
            && now.duration_since(last_act) >= self.config.silent_peer_drop
        {
            self.handle_disconnect_for_waiters(&UpstreamError::Disconnected(
                "silent upstream peer timeout".to_owned(),
            ));
        }

        // Make-before-break scheduled rotation.
        if self.primary.is_some()
            && let Some(opened_at) = self.primary_opened_at
            && now.duration_since(opened_at) >= self.config.rotate_after
            && let Err(err) = self.rotate_make_before_break()
        {
            self.handle_disconnect_for_waiters(&err);
        }

        // Periodic heartbeat.
        if let Some(conn) = &mut self.primary
            && let Some(last_hb) = self.last_heartbeat_at
            && now.duration_since(last_hb) >= self.config.heartbeat_interval
        {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            if conn
                .send_frame(&GatewayClientFrame::Heartbeat { client_time_ms: ms })
                .is_ok()
            {
                self.last_heartbeat_at = Some(now);
            } else {
                self.handle_disconnect_for_waiters(&UpstreamError::Disconnected(
                    "heartbeat send failed".to_owned(),
                ));
            }
        }
    }

    fn step_io(&mut self) {
        if self.waiters.is_empty() {
            return;
        }
        if let Err(err) = self.ensure_primary() {
            self.handle_disconnect_for_waiters(&err);
            return;
        }
        let poll_res = if let Some(conn) = &mut self.primary {
            conn.recv_frame(self.config.poll_interval)
        } else {
            return;
        };
        match poll_res {
            Ok(Some(frame)) => {
                let should_rotate = self.handle_server_frame(frame);
                if should_rotate
                    && !self.waiters.is_empty()
                    && let Err(err) = self.rotate_make_before_break()
                {
                    self.handle_disconnect_for_waiters(&err);
                }
            }
            Ok(None) => {}
            Err(err) => {
                self.handle_disconnect_for_waiters(&err);
            }
        }
    }

    fn shutdown(&mut self) {
        self.drop_primary();
        for mut waiter in self.waiters.drain(..) {
            if !waiter.collected_events.is_empty() {
                if let Some(resp) = waiter.flush_collected_events() {
                    let _ = waiter.tx.send(resp);
                }
            } else {
                let _ = waiter.tx.send(MuxResponse::ShuttingDown);
            }
        }
    }
}

/// Run a single subscription directly in-process without a Local Multiplexer daemon.
pub fn run_direct_subscription(
    subscription: SubscriptionSpec,
    since: Option<String>,
    connector: Arc<dyn UpstreamConnector>,
    config: MuxConfig,
) -> MuxResponse {
    let mut engine = MuxEngine::new(config, connector, "direct".to_owned());
    let (tx, rx) = mpsc::channel();
    engine.add_waiter(subscription, since, tx);

    while !engine.waiters.is_empty() {
        engine.step_io();
        engine.tick_timers();
        if let Ok(resp) = rx.try_recv() {
            engine.shutdown();
            return resp;
        }
    }

    rx.try_recv().unwrap_or_else(|_| MuxResponse::Error {
        code: ExitCode::Unavailable.as_u8(),
        message: "wait terminated without verdict".to_owned(),
    })
}

/// Running Local Multiplexer daemon handle (for tests and graceful shutdown).
pub struct MuxDaemon {
    socket_path: PathBuf,
    shutdown_flag: Arc<AtomicBool>,
    engine_handle: Option<thread::JoinHandle<MuxStats>>,
    accept_handle: Option<thread::JoinHandle<()>>,
}

impl MuxDaemon {
    pub fn start(
        socket_path: PathBuf,
        connector: Arc<dyn UpstreamConnector>,
        config: MuxConfig,
        external_shutdown: Option<&'static AtomicBool>,
    ) -> Result<Self, MuxError> {
        prepare_bind_socket(&socket_path)?;
        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| MuxError::Io(format!("bind {}: {e}", socket_path.display())))?;
        set_socket_permissions_0600(&socket_path)?;
        listener
            .set_nonblocking(true)
            .map_err(|e| MuxError::Io(format!("set_nonblocking: {e}")))?;

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx): (Sender<EngineCommand>, Receiver<EngineCommand>) = mpsc::channel();

        let eng_shutdown = Arc::clone(&shutdown_flag);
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
                    match cmd {
                        EngineCommand::Subscribe {
                            subscription,
                            since,
                            reply,
                        } => {
                            engine.add_waiter(subscription, since, reply);
                        }
                        EngineCommand::Status { reply } => {
                            let s = engine.stats();
                            let _ = reply.send(MuxResponse::Status {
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
                if eng_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                engine.step_io();
                engine.tick_timers();
                if engine.waiters.is_empty() {
                    thread::sleep(Duration::from_millis(15));
                }
            }
            engine.shutdown();
            engine.stats()
        });

        let acc_shutdown = Arc::clone(&shutdown_flag);
        let acc_started = Instant::now();
        let accept_handle = thread::spawn(move || {
            while !acc_shutdown.load(Ordering::SeqCst)
                && !external_shutdown.is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let tx = cmd_tx.clone();
                        let sf = Arc::clone(&acc_shutdown);
                        thread::spawn(move || {
                            handle_client_connection(stream, tx, sf, acc_started)
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            socket_path,
            shutdown_flag,
            engine_handle: Some(engine_handle),
            accept_handle: Some(accept_handle),
        })
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn stop(mut self) -> Option<MuxStats> {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let stats = self.engine_handle.take().and_then(|h| h.join().ok());
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
        stats
    }

    pub fn wait(mut self) -> Option<MuxStats> {
        let stats = self.engine_handle.take().and_then(|h| h.join().ok());
        self.shutdown_flag.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
        stats
    }
}

impl Drop for MuxDaemon {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        if let Some(h) = self.engine_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn handle_client_connection(
    mut stream: UnixStream,
    cmd_tx: Sender<EngineCommand>,
    shutdown_flag: Arc<AtomicBool>,
    started_at: Instant,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(reader_stream);
    let req = match read_ipc_frame::<MuxRequest, _>(&mut reader, MAX_IPC_FRAME_BYTES) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(err) => {
            let _ = write_ipc_frame(
                &mut stream,
                &MuxResponse::Error {
                    code: ExitCode::UsageError.as_u8(),
                    message: err.to_string(),
                },
                MAX_IPC_FRAME_BYTES,
            );
            return;
        }
    };

    match req {
        MuxRequest::Ping => {
            let _ = write_ipc_frame(
                &mut stream,
                &MuxResponse::Pong {
                    pid: std::process::id(),
                    uptime_secs: started_at.elapsed().as_secs(),
                },
                MAX_IPC_FRAME_BYTES,
            );
        }
        MuxRequest::Status => {
            let (tx, rx) = mpsc::channel();
            if cmd_tx.send(EngineCommand::Status { reply: tx }).is_ok()
                && let Ok(resp) = rx.recv_timeout(Duration::from_secs(2))
            {
                let _ = write_ipc_frame(&mut stream, &resp, MAX_IPC_FRAME_BYTES);
            }
        }
        MuxRequest::Shutdown => {
            shutdown_flag.store(true, Ordering::SeqCst);
            let _ = cmd_tx.send(EngineCommand::Shutdown);
            let _ = write_ipc_frame(&mut stream, &MuxResponse::ShuttingDown, MAX_IPC_FRAME_BYTES);
        }
        MuxRequest::Subscribe {
            subscription,
            since,
        } => {
            let (tx, rx) = mpsc::channel();
            if cmd_tx
                .send(EngineCommand::Subscribe {
                    subscription,
                    since,
                    reply: tx,
                })
                .is_err()
            {
                let _ = write_ipc_frame(
                    &mut stream,
                    &MuxResponse::Error {
                        code: ExitCode::Unavailable.as_u8(),
                        message: "multiplexer shutting down".to_owned(),
                    },
                    MAX_IPC_FRAME_BYTES,
                );
                return;
            }
            if let Ok(resp) = rx.recv() {
                let _ = write_ipc_frame(&mut stream, &resp, MAX_IPC_FRAME_BYTES);
            }
        }
    }
}

/// Send one request to a running Local Multiplexer daemon after verifying socket security.
pub fn send_mux_request(
    path: &Path,
    req: &MuxRequest,
    read_timeout: Option<Duration>,
) -> Result<MuxResponse, MuxError> {
    if let Some(parent) = path.parent() {
        verify_secure_dir(parent)?;
    }
    verify_socket_file(path, false)?;
    let mut stream = UnixStream::connect(path)
        .map_err(|e| MuxError::Io(format!("connect {}: {e}", path.display())))?;
    let _ = stream.set_read_timeout(read_timeout);
    write_ipc_frame(&mut stream, req, MAX_IPC_FRAME_BYTES)
        .map_err(|e| MuxError::Protocol(e.to_string()))?;
    let mut reader = BufReader::new(stream);
    match read_ipc_frame::<MuxResponse, _>(&mut reader, MAX_IPC_FRAME_BYTES)
        .map_err(|e| MuxError::Protocol(e.to_string()))?
    {
        Some(resp) => Ok(resp),
        None => Err(MuxError::Io(
            "daemon closed connection without response".to_owned(),
        )),
    }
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
    if !no_mux && socket_path.exists() {
        let req = MuxRequest::Subscribe {
            subscription: subscription.clone(),
            since: since.clone(),
        };
        let timeout = subscription
            .timeout_secs()
            .map(|s| Duration::from_secs(s.saturating_add(10)));
        match send_mux_request(socket_path, &req, timeout) {
            Ok(resp) => return resp,
            Err(MuxError::Io(_)) => {
                // Daemon not running or stale socket — fall back cleanly to direct connection.
            }
            Err(err) => {
                return MuxResponse::Error {
                    code: ExitCode::Unavailable.as_u8(),
                    message: err.to_string(),
                };
            }
        }
    }
    run_direct_subscription(subscription, since, fallback_connector, config)
}

fn current_rfc3339_secs() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Minimal UTC RFC3339 formatter without pulling in chrono/time crates.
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
        assert!(d.insert("c")); // evicts "a"
        assert!(!d.insert("b"));
        assert!(d.insert("a")); // re-inserted after eviction
    }

    #[test]
    fn multiplexes_concurrent_waiters_over_single_upstream() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");

        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![
            MockAction::Sleep(Duration::from_millis(50)),
            MockAction::Frame(GatewayServerFrame::Event {
                event: Box::new(make_check_event(1, "d-1", "success")),
            }),
        ]);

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

        assert_eq!(
            mock.total_connections(),
            1,
            "all waiters shared 1 upstream connection"
        );
        let _ = daemon.stop();
    }

    #[test]
    fn make_before_break_rotation_syncs_and_dedupes() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");

        let mock = Arc::new(MockUpstreamConnector::new());
        // Connection 0 emits event d-1 (non-matching comment) and sleeps past rotate_after.
        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                event: Box::new(make_check_event(1, "d-dup", "neutral")),
            }),
            MockAction::Sleep(Duration::from_millis(100)),
        ]);
        // Connection 1 replays d-dup (must be deduped) and emits d-2 matching success.
        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                event: Box::new(make_check_event(1, "d-dup", "neutral")),
            }),
            MockAction::Frame(GatewayServerFrame::Event {
                event: Box::new(make_check_event(2, "d-2", "success")),
            }),
        ]);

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
                // d-dup MUST appear only once despite replay across rotation boundary!
                let ids: Vec<&str> = batch
                    .events
                    .iter()
                    .map(|e| e.delivery_id.as_str())
                    .collect();
                assert_eq!(ids, vec!["d-dup", "d-2"]);
            }
            other => panic!("expected Digest, got {other:?}"),
        }

        assert!(
            mock.total_connections() >= 2,
            "expected make-before-break rotation"
        );
        assert!(
            !mock.sent_frames_for(1).is_empty(),
            "replacement connection must receive SyncInterests"
        );
        let stats = daemon.stop().expect("stats");
        assert!(stats.rotation_count >= 1);
    }

    #[test]
    fn disconnect_during_settle_window_still_flushes_collected_events() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![
            MockAction::Frame(GatewayServerFrame::Event {
                event: Box::new(make_check_event(10, "d-10", "success")),
            }),
            MockAction::Disconnect,
        ]);

        let spec = SubscriptionSpec::Watch(Box::new(WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            realtime: true,
            settle_secs: 5,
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
                assert_eq!(batch.event_count, 1);
                assert_eq!(batch.events[0].delivery_id, "d-10");
                assert_eq!(batch.next_cursor, "seq_10");
            }
            other => panic!("expected flushed DigestBatch on settle disconnect, got {other:?}"),
        }
    }

    #[test]
    fn silent_peer_triggers_reconnect_and_resync() {
        let mock = Arc::new(MockUpstreamConnector::new());
        mock.push_connection_script(vec![MockAction::Sleep(Duration::from_millis(200))]);
        mock.push_connection_script(vec![MockAction::Frame(GatewayServerFrame::Event {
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
    fn refuses_second_daemon_on_live_socket() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("run").join("wfg.sock");
        let mock = Arc::new(MockUpstreamConnector::new());

        let d1 = MuxDaemon::start(sock.clone(), mock.clone(), MuxConfig::default(), None)
            .expect("first daemon");
        let err = MuxDaemon::start(sock.clone(), mock, MuxConfig::default(), None)
            .err()
            .expect("second daemon must fail");
        assert!(matches!(err, MuxError::AlreadyRunning(_)));
        let _ = d1.stop();
    }
}
