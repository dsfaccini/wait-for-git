use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::process::ExitCode as ProcessExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use wfg_mux::{
    GatewayConnector, MuxConfig, MuxDaemon, default_socket_path, install_shutdown_handlers,
    ping_socket, send_mux_request, subscribe_with_fallback, verify_secure_dir, verify_socket_file,
};
use wfg_proto::parse::{
    parse_cursor, parse_quiet_hours, parse_settle_secs, parse_timeout_secs, parse_window_secs,
    validate_repo_slug,
};
use wfg_proto::{
    CiUntil, ExitCode, IssueEventMode, MuxRequest, MuxResponse, PrMode, SubscriptionSpec, Verdict,
    VerdictOutput, WaitSpec, WaitTarget, WatchSpec,
};
use zeroize::Zeroize;

mod config;
mod docs;
mod setup;

use config::{
    Credentials, DEFAULT_GATEWAY_URL, HostPaths, SkillState, check_config_permissions,
    check_skill_drift, detect_repo_from_git, detect_scro, install_skill_files,
    load_runtime_credentials, save_credentials_file, uninstall_files,
};
use docs::{find_topic, format_topic_index};
use setup::{
    DEFAULT_GITHUB_CLIENT_ID, HttpAuthFlowClient, default_sleep, run_device_flow_exchange,
};

#[derive(Debug, Parser)]
#[command(
    name = "wfg",
    version,
    about = "Wait on GitHub events via push and coalesced digests instead of polling."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Wait on one or more pull requests.
    Pr(PrArgs),
    /// Wait on a GitHub Actions workflow run.
    Run(RunArgs),
    /// Wait on a commit status context.
    Status(StatusArgs),
    /// Wait on an issue event.
    Issue(IssueArgs),
    /// Wait on a release event.
    Release(ReleaseArgs),
    /// Wait on a deployment status event.
    Deploy(DeployArgs),
    /// Wait on an arbitrary normalized webhook event key.
    Event(EventArgs),
    /// Monitor ongoing repository or PR activity in Digest Windows or real-time bursts.
    Watch(WatchArgs),
    /// Manage the Local Multiplexer daemon.
    Mux(MuxArgs),
    /// Authenticate with GitHub Device Flow, store a Machine Key, and install SKILL.md.
    Setup(SetupArgs),
    /// Check credential permissions, scro integration, skill drift, and mux health.
    Doctor(DoctorArgs),
    /// Check version and print safe upgrade instructions.
    Update,
    /// Stop the Local Multiplexer and remove installed skill files (and config with --purge).
    Uninstall(UninstallArgs),
    /// Print the embedded agent skill Markdown offline.
    Skill,
    /// Print offline documentation and canonical waitforgit.dev links.
    Docs {
        /// Optional topic name.
        topic: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum UntilArg {
    Green,
    Complete,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IssueOnArg {
    Comment,
    Label,
    Closed,
    Assigned,
}

#[derive(Debug, Args)]
struct CommonWaitFlags {
    #[arg(long)]
    repo: Option<String>,
    #[arg(long, default_value = "1h")]
    timeout: String,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    progress: bool,
    #[arg(long)]
    no_mux: bool,
}

#[derive(Debug, Args)]
struct PrArgs {
    /// Optional `<number>` and/or `<mode>` (`ready|ci|review|comment|label|queue|closed`).
    #[arg(value_name = "ARG")]
    positionals: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    prs: Vec<u64>,
    #[arg(long)]
    prs_file: Option<String>,
    #[arg(long)]
    head: Option<String>,
    #[arg(long)]
    follow_head: bool,
    #[arg(long, value_enum, default_value_t = UntilArg::Green)]
    until: UntilArg,
    #[arg(long)]
    fail_fast: bool,
    #[arg(long)]
    ignore: Vec<String>,
    #[arg(long)]
    await_check: Vec<String>,
    #[arg(long)]
    allow_threads: bool,
    #[arg(long)]
    reviewer: Option<String>,
    #[arg(long)]
    marker: Option<String>,
    #[arg(long)]
    since: Option<String>,
    #[arg(long)]
    exclude_author: Vec<String>,
    #[arg(long)]
    added: Vec<String>,
    #[arg(long)]
    removed: Vec<String>,
    #[arg(long, default_value = "90s")]
    cancel_grace: String,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct RunArgs {
    run_id: Option<u64>,
    #[arg(long)]
    workflow: Option<String>,
    #[arg(long)]
    sha: Option<String>,
    #[arg(long)]
    branch: Option<String>,
    #[arg(long)]
    attempt: Option<u64>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct StatusArgs {
    #[arg(long)]
    sha: String,
    #[arg(long)]
    context: String,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct IssueArgs {
    number: u64,
    #[arg(long, value_enum, default_value_t = IssueOnArg::Comment)]
    on: IssueOnArg,
    #[arg(long)]
    since: Option<String>,
    #[arg(long)]
    exclude_author: Vec<String>,
    #[arg(long)]
    added: Vec<String>,
    #[arg(long)]
    removed: Vec<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct ReleaseArgs {
    tag: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct DeployArgs {
    #[arg(long)]
    environment: Option<String>,
    #[arg(long)]
    sha: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct EventArgs {
    #[arg(long)]
    on: String,
    #[arg(long)]
    since: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct WatchArgs {
    #[arg(long)]
    repo: Option<String>,
    #[arg(long, value_delimiter = ',')]
    prs: Vec<u64>,
    #[arg(long, default_value = "5m")]
    window: String,
    #[arg(long)]
    realtime: bool,
    #[arg(long, default_value = "3s")]
    settle: String,
    #[arg(long)]
    exit_on_batch: bool,
    #[arg(long)]
    stream: bool,
    #[arg(long)]
    inbox_file: Option<String>,
    #[arg(long)]
    since: Option<String>,
    #[arg(long)]
    quiet_hours: Option<String>,
    #[arg(long)]
    urgent_on: Vec<String>,
    #[arg(long)]
    ignore_self: bool,
    #[arg(long)]
    ignore_bots: bool,
    #[arg(long)]
    max_wakes_per_hour: Option<u32>,
    #[arg(long)]
    timeout: Option<String>,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    progress: bool,
    #[arg(long)]
    no_mux: bool,
}

#[derive(Debug, Args)]
struct MuxArgs {
    #[command(subcommand)]
    action: MuxAction,
}

#[derive(Debug, Subcommand)]
enum MuxAction {
    Start,
    Stop,
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct SetupArgs {
    #[arg(long)]
    gateway_url: Option<String>,
    #[arg(long)]
    self_hosted: bool,
    #[arg(long)]
    own_app: bool,
    #[arg(long)]
    non_interactive: bool,
    #[arg(long)]
    api_key_stdin: bool,
    #[arg(long)]
    skip_skill_install: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UninstallArgs {
    #[arg(long)]
    purge: bool,
}

fn parse_pr_mode(raw: &str) -> Result<PrMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ready" => Ok(PrMode::Ready),
        "ci" => Ok(PrMode::Ci),
        "review" => Ok(PrMode::Review),
        "comment" => Ok(PrMode::Comment),
        "label" => Ok(PrMode::Label),
        "queue" => Ok(PrMode::Queue),
        "closed" => Ok(PrMode::Closed),
        other => Err(format!(
            "unknown pr mode '{other}' (expected ready|ci|review|comment|label|queue|closed)"
        )),
    }
}

fn parse_prs_file(path: &str) -> Result<Vec<u64>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read --prs-file '{path}': {e}"))?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        for tok in stripped.split([',', ' ', '\t']) {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            let num: u64 = trimmed
                .parse()
                .map_err(|_| format!("invalid PR number '{trimmed}' in {path}"))?;
            if num == 0 {
                return Err(format!("invalid PR number '0' in {path}"));
            }
            out.push(num);
        }
    }
    Ok(out)
}

fn resolve_repo(explicit: Option<&str>) -> Result<String, String> {
    match explicit {
        Some(raw) => validate_repo_slug(raw).map_err(|e| e.to_string()),
        None => detect_repo_from_git(),
    }
}

fn validate_optional_cursor(since: &Option<String>) -> Result<(), String> {
    if let Some(raw) = since {
        let _ = parse_cursor(raw).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn build_pr_spec(args: &PrArgs, repo: String) -> Result<WaitSpec, String> {
    let mut pr_numbers = args.prs.clone();
    if let Some(path) = &args.prs_file {
        pr_numbers.extend(parse_prs_file(path)?);
    }
    let mut mode = PrMode::Ready;
    match args.positionals.as_slice() {
        [] => {}
        [first] => {
            if let Ok(num) = first.parse::<u64>() {
                if num == 0 {
                    return Err("PR number must be positive".to_owned());
                }
                pr_numbers.push(num);
            } else {
                mode = parse_pr_mode(first)?;
            }
        }
        [first, second] => {
            let num: u64 = first
                .parse()
                .map_err(|_| format!("invalid PR number '{first}'"))?;
            if num == 0 {
                return Err("PR number must be positive".to_owned());
            }
            pr_numbers.push(num);
            mode = parse_pr_mode(second)?;
        }
        _ => return Err("too many positional arguments for `wfg pr`".to_owned()),
    }
    if pr_numbers.is_empty() {
        return Err("specify a PR number, --prs, or --prs-file".to_owned());
    }
    let timeout_secs = parse_timeout_secs(&args.common.timeout).map_err(|e| e.to_string())?;
    let cancel_grace_secs = parse_settle_secs(&args.cancel_grace).map_err(|e| e.to_string())?;
    validate_optional_cursor(&args.since)?;

    Ok(WaitSpec {
        target: WaitTarget::Pr(mode),
        repo,
        pr_numbers,
        head: args.head.clone(),
        follow_head: args.follow_head,
        timeout_secs,
        until: match args.until {
            UntilArg::Green => CiUntil::Green,
            UntilArg::Complete => CiUntil::Complete,
        },
        fail_fast: args.fail_fast,
        ignore: args.ignore.clone(),
        await_check: args.await_check.clone(),
        allow_threads: args.allow_threads,
        reviewer: args.reviewer.clone(),
        marker: args.marker.clone(),
        since: args.since.clone(),
        exclude_author: args.exclude_author.clone(),
        added: args.added.clone(),
        removed: args.removed.clone(),
        cancel_grace_secs,
        ..WaitSpec::default()
    })
}

fn build_watch_spec(args: &WatchArgs, repo: String) -> Result<WatchSpec, String> {
    let window_secs = parse_window_secs(&args.window).map_err(|e| e.to_string())?;
    let settle_secs = parse_settle_secs(&args.settle).map_err(|e| e.to_string())?;
    let timeout_secs = match &args.timeout {
        Some(raw) => Some(parse_timeout_secs(raw).map_err(|e| e.to_string())?),
        None => None,
    };
    validate_optional_cursor(&args.since)?;
    if let Some(qh) = &args.quiet_hours {
        let _ = parse_quiet_hours(qh).map_err(|e| e.to_string())?;
    }
    Ok(WatchSpec {
        repo,
        prs: args.prs.clone(),
        window_secs,
        realtime: args.realtime,
        settle_secs,
        exit_on_batch: args.exit_on_batch || !args.stream,
        since: args.since.clone(),
        quiet_hours: args.quiet_hours.clone(),
        urgent_on: args.urgent_on.clone(),
        ignore_self: args.ignore_self,
        ignore_bots: args.ignore_bots,
        max_wakes_per_hour: args.max_wakes_per_hour,
        timeout_secs,
    })
}

fn emit_verdict(out: &VerdictOutput, json: bool) -> ProcessExitCode {
    if json {
        if let Ok(line) = serde_json::to_string(out) {
            println!("{line}");
        }
    } else {
        println!("{}", out.summary_line());
    }
    ProcessExitCode::from(out.exit_code)
}

fn emit_response(
    resp: MuxResponse,
    repo: &str,
    target: &str,
    json: bool,
    inbox_file: Option<&str>,
) -> ProcessExitCode {
    match resp {
        MuxResponse::Verdict(v) => emit_verdict(&v, json),
        MuxResponse::Digest(batch) => {
            if let Some(path) = inbox_file
                && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
                && let Ok(line) = serde_json::to_string(&batch)
            {
                let _ = writeln!(file, "{line}");
            }
            if json {
                if let Ok(line) = serde_json::to_string(&batch) {
                    println!("{line}");
                }
            } else {
                println!("{}", batch.summary_line());
            }
            ProcessExitCode::from(ExitCode::Match.as_u8())
        }
        MuxResponse::Error { code, message } => {
            let v = VerdictOutput::simple(Verdict::Unavailable, repo, target, Some(message));
            let mut out = v;
            out.exit_code = code.min(6);
            emit_verdict(&out, json)
        }
        MuxResponse::ShuttingDown => {
            let v = VerdictOutput::simple(
                Verdict::Unavailable,
                repo,
                target,
                Some("local multiplexer shutting down".to_owned()),
            );
            emit_verdict(&v, json)
        }
        other => {
            let v = VerdictOutput::simple(
                Verdict::Unavailable,
                repo,
                target,
                Some(format!("unexpected mux response: {other:?}")),
            );
            emit_verdict(&v, json)
        }
    }
}

fn execute_subscription(
    paths: &HostPaths,
    subscription: SubscriptionSpec,
    since: Option<String>,
    no_mux: bool,
    progress: bool,
    json: bool,
    inbox_file: Option<&str>,
) -> ProcessExitCode {
    let repo = subscription.repo().to_owned();
    let target = match &subscription {
        SubscriptionSpec::Wait(w) => w.target_label(),
        SubscriptionSpec::Watch(_) => "watch".to_owned(),
    };

    let (api_key, gateway_url) = match load_runtime_credentials(paths) {
        Ok(pair) => pair,
        Err(msg) => {
            let out = VerdictOutput::simple(Verdict::Unavailable, repo, target, Some(msg));
            return emit_verdict(&out, json);
        }
    };

    if progress {
        eprintln!("wfg: waiting on {repo} ({target}) via {gateway_url}");
    }

    let connector = match GatewayConnector::new(&gateway_url, api_key, Duration::from_secs(10)) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            let out =
                VerdictOutput::simple(Verdict::Unavailable, repo, target, Some(err.to_string()));
            return emit_verdict(&out, json);
        }
    };

    let sock = default_socket_path();
    let resp = subscribe_with_fallback(
        &sock,
        subscription,
        since,
        no_mux,
        connector,
        MuxConfig::default(),
    );
    emit_response(resp, &repo, &target, json, inbox_file)
}

fn run_setup(args: SetupArgs, paths: &HostPaths) -> ProcessExitCode {
    let gateway_url = args
        .gateway_url
        .clone()
        .unwrap_or_else(|| DEFAULT_GATEWAY_URL.to_owned());
    let scro = detect_scro(paths);

    if args.self_hosted && args.own_app {
        eprintln!(
            "Sovereign App mode: register your private GitHub App via the 2-click App Manifest flow pointing webhooks to {}/webhooks/github",
            gateway_url.trim_end_matches('/')
        );
    } else if args.self_hosted {
        eprintln!(
            "Official App Relay mode: verify your Gateway domain via POST {}/v1/relay/verify",
            gateway_url.trim_end_matches('/')
        );
    }

    let (mut api_key, key_id, login) = if args.api_key_stdin {
        let mut raw = String::new();
        if let Err(e) = io::stdin().read_to_string(&mut raw) {
            eprintln!("error reading API key from stdin: {e}");
            return ProcessExitCode::from(ExitCode::UsageError.as_u8());
        }
        let trimmed = raw.trim().to_owned();
        raw.zeroize();
        if !trimmed.starts_with("wfg_") {
            eprintln!("error: expected a wfg_ Machine Key on stdin");
            return ProcessExitCode::from(ExitCode::UsageError.as_u8());
        }
        (trimmed, None, None)
    } else if args.non_interactive {
        eprintln!("error: --non-interactive requires --api-key-stdin");
        return ProcessExitCode::from(ExitCode::UsageError.as_u8());
    } else {
        let client_id = std::env::var("WFG_GITHUB_CLIENT_ID")
            .unwrap_or_else(|_| DEFAULT_GITHUB_CLIENT_ID.to_owned());
        let client = HttpAuthFlowClient {
            timeout: Duration::from_secs(15),
        };
        match run_device_flow_exchange(
            &client,
            &gateway_url,
            &client_id,
            |code| {
                eprintln!(
                    "Open {} and enter code: {}",
                    code.verification_uri, code.user_code
                );
            },
            default_sleep,
        ) {
            Ok(resp) => (resp.api_key, resp.key_id, resp.login),
            Err(msg) => {
                eprintln!("error: {msg}");
                return ProcessExitCode::from(ExitCode::Unavailable.as_u8());
            }
        }
    };

    let mode = if args.self_hosted && args.own_app {
        "sovereign_app"
    } else if args.self_hosted {
        "official_app_relay"
    } else {
        "hosted"
    };

    let creds = Credentials {
        api_key: api_key.clone(),
        gateway_url: gateway_url.clone(),
        key_id,
        login: login.clone(),
        mode: Some(mode.to_owned()),
    };
    if let Err(err) = save_credentials_file(&paths.credentials_path, &creds) {
        api_key.zeroize();
        eprintln!("error saving credentials: {err}");
        return ProcessExitCode::from(ExitCode::Unavailable.as_u8());
    }
    api_key.zeroize();

    let skills = if args.skip_skill_install {
        Vec::new()
    } else {
        install_skill_files(paths)
    };

    let skill_warning = skills
        .iter()
        .any(|s| matches!(s.state, SkillState::Symlinked | SkillState::Error(_)));

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SetupSummary<'a> {
        status: &'static str,
        gateway_url: &'a str,
        mode: &'a str,
        credentials_path: String,
        scro_detected: bool,
        skills: Vec<config::SkillInstallOutcome>,
    }

    let summary = SetupSummary {
        status: if skill_warning {
            "ok_with_warnings"
        } else {
            "ok"
        },
        gateway_url: &gateway_url,
        mode,
        credentials_path: paths.credentials_path.display().to_string(),
        scro_detected: scro.detected,
        skills,
    };

    if scro.detected {
        eprintln!(
            "scro detected: store WFG_API_KEY in the scro vault and run `scro run -- wfg ...` (WFG_API_KEY takes precedence over credentials.json)."
        );
    }
    if skill_warning {
        eprintln!("warning: one or more SKILL.md targets were skipped (symlink or error).");
    }

    if args.json {
        if let Ok(line) = serde_json::to_string(&summary) {
            println!("{line}");
        }
    } else {
        println!(
            "SETUP_OK gateway={} mode={} scroDetected={} creds={}",
            summary.gateway_url, summary.mode, summary.scro_detected, summary.credentials_path
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn run_doctor(args: DoctorArgs, paths: &HostPaths) -> ProcessExitCode {
    let (creds_ok, creds_detail) = check_config_permissions(paths);
    let scro = detect_scro(paths);
    let skills = check_skill_drift(paths);
    let sock = default_socket_path();
    let mux_detail = if sock.exists() {
        let dir_ok = sock.parent().map(verify_secure_dir).transpose();
        let sock_ok = verify_socket_file(&sock, true);
        let ping_ok = ping_socket(&sock, Duration::from_millis(250));
        match (dir_ok, sock_ok, ping_ok) {
            (Ok(_), Ok(()), Ok(MuxResponse::Pong { pid, uptime_secs })) => {
                (true, format!("running (pid={pid}, uptime={uptime_secs}s)"))
            }
            (Ok(_), Ok(()), Err(_)) => (true, "stale socket file present".to_owned()),
            (Err(e), _, _) | (_, Err(e), _) => (false, e.to_string()),
            (_, _, Ok(other)) => (false, format!("unexpected ping response: {other:?}")),
        }
    } else {
        (true, "not running (direct fallback active)".to_owned())
    };

    let skills_ok = skills
        .iter()
        .all(|s| matches!(s.state, SkillState::Current));
    let overall_ok = creds_ok && mux_detail.0 && skills_ok;

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DoctorReport {
        ok: bool,
        credentials_ok: bool,
        credentials_detail: String,
        scro: config::ScroStatus,
        skills: Vec<config::SkillInstallOutcome>,
        mux_ok: bool,
        mux_detail: String,
        mux_socket: String,
    }

    let report = DoctorReport {
        ok: overall_ok,
        credentials_ok: creds_ok,
        credentials_detail: creds_detail.clone(),
        scro,
        skills,
        mux_ok: mux_detail.0,
        mux_detail: mux_detail.1.clone(),
        mux_socket: sock.display().to_string(),
    };

    if args.json {
        if let Ok(line) = serde_json::to_string(&report) {
            println!("{line}");
        }
    } else {
        println!(
            "DOCTOR {} creds={} mux={} scro={} skills={}",
            if report.ok { "OK" } else { "WARN" },
            report.credentials_detail,
            report.mux_detail,
            report.scro.detected,
            if skills_ok { "current" } else { "attention" }
        );
    }

    if overall_ok {
        ProcessExitCode::from(ExitCode::Match.as_u8())
    } else {
        ProcessExitCode::from(ExitCode::Blocked.as_u8())
    }
}

fn run_mux(args: MuxArgs, paths: &HostPaths) -> ProcessExitCode {
    let sock = default_socket_path();
    match args.action {
        MuxAction::Start => {
            let (api_key, gateway_url) = match load_runtime_credentials(paths) {
                Ok(pair) => pair,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::Unavailable.as_u8());
                }
            };
            let connector =
                match GatewayConnector::new(&gateway_url, api_key, Duration::from_secs(10)) {
                    Ok(c) => Arc::new(c),
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ProcessExitCode::from(ExitCode::Unavailable.as_u8());
                    }
                };
            let shutdown = install_shutdown_handlers();
            match MuxDaemon::start(
                sock.clone(),
                connector,
                MuxConfig::default(),
                Some(shutdown),
            ) {
                Ok(daemon) => {
                    eprintln!(
                        "Local Multiplexer listening on {}",
                        daemon.socket_path().display()
                    );
                    let _ = daemon.wait();
                    ProcessExitCode::from(ExitCode::Match.as_u8())
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ProcessExitCode::from(ExitCode::Unavailable.as_u8())
                }
            }
        }
        MuxAction::Stop => {
            match send_mux_request(&sock, &MuxRequest::Shutdown, Some(Duration::from_secs(2))) {
                Ok(MuxResponse::ShuttingDown) => {
                    println!("MUX_STOPPED {}", sock.display());
                    ProcessExitCode::from(ExitCode::Match.as_u8())
                }
                Ok(other) => {
                    eprintln!("unexpected response: {other:?}");
                    ProcessExitCode::from(ExitCode::Unavailable.as_u8())
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ProcessExitCode::from(ExitCode::Unavailable.as_u8())
                }
            }
        }
        MuxAction::Status { json } => {
            match send_mux_request(&sock, &MuxRequest::Status, Some(Duration::from_secs(2))) {
                Ok(resp) => {
                    if json {
                        if let Ok(line) = serde_json::to_string(&resp) {
                            println!("{line}");
                        }
                    } else {
                        match resp {
                            MuxResponse::Status {
                                pid,
                                uptime_secs,
                                active_waiters,
                                primary_connected,
                                rotation_count,
                                reconnect_count,
                                socket_path,
                            } => {
                                println!(
                                    "MUX_RUNNING pid={pid} uptime={uptime_secs}s waiters={active_waiters} connected={primary_connected} rotations={rotation_count} reconnects={reconnect_count} socket={socket_path}"
                                );
                            }
                            other => println!("{other:?}"),
                        }
                    }
                    ProcessExitCode::from(ExitCode::Match.as_u8())
                }
                Err(err) => {
                    eprintln!("mux not running: {err}");
                    ProcessExitCode::from(ExitCode::Unavailable.as_u8())
                }
            }
        }
    }
}

fn main() -> ProcessExitCode {
    let cli = Cli::parse();
    let paths = HostPaths::from_env();

    match cli.command {
        Command::Skill => {
            print!("{}", docs::EMBEDDED_SKILL_MD);
            ProcessExitCode::from(ExitCode::Match.as_u8())
        }
        Command::Docs { topic } => match topic {
            None => {
                print!("{}", format_topic_index());
                ProcessExitCode::from(ExitCode::Match.as_u8())
            }
            Some(slug) => match find_topic(&slug) {
                Some(entry) => {
                    println!(
                        "{}\n\nCanonical URL: {}",
                        entry.content.trim_end(),
                        entry.url
                    );
                    ProcessExitCode::from(ExitCode::Match.as_u8())
                }
                None => {
                    eprintln!("unknown docs topic '{slug}'.\n{}", format_topic_index());
                    ProcessExitCode::from(ExitCode::UsageError.as_u8())
                }
            },
        },
        Command::Update => {
            println!(
                "wfg {} — upgrade with `uv tool upgrade wfg`, `pip install -U wfg`, or `npm install -g wfg`",
                env!("CARGO_PKG_VERSION")
            );
            ProcessExitCode::from(ExitCode::Match.as_u8())
        }
        Command::Uninstall(args) => {
            let sock = default_socket_path();
            if sock.exists() {
                let _ =
                    send_mux_request(&sock, &MuxRequest::Shutdown, Some(Duration::from_secs(2)));
            }
            let (removed, skipped) = uninstall_files(&paths, args.purge);
            for s in &skipped {
                eprintln!("skipped: {s}");
            }
            println!(
                "UNINSTALL_OK removed={} skipped={} purged={}",
                removed.len(),
                skipped.len(),
                args.purge
            );
            ProcessExitCode::from(ExitCode::Match.as_u8())
        }
        Command::Setup(args) => run_setup(args, &paths),
        Command::Doctor(args) => run_doctor(args, &paths),
        Command::Mux(args) => run_mux(args, &paths),
        Command::Pr(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let spec = match build_pr_spec(&args, repo) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Wait(Box::new(spec)),
                args.since,
                args.common.no_mux,
                args.common.progress,
                args.common.json,
                None,
            )
        }
        Command::Run(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let spec = WaitSpec {
                target: WaitTarget::Run,
                repo,
                run_id: args.run_id,
                workflow: args.workflow,
                sha: args.sha,
                branch: args.branch,
                attempt: args.attempt,
                timeout_secs,
                ..WaitSpec::default()
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Wait(Box::new(spec)),
                None,
                args.common.no_mux,
                args.common.progress,
                args.common.json,
                None,
            )
        }
        Command::Status(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let spec = WaitSpec {
                target: WaitTarget::Status,
                repo,
                sha: Some(args.sha),
                context: Some(args.context),
                timeout_secs,
                ..WaitSpec::default()
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Wait(Box::new(spec)),
                None,
                args.common.no_mux,
                args.common.progress,
                args.common.json,
                None,
            )
        }
        Command::Issue(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            if let Err(msg) = validate_optional_cursor(&args.since) {
                eprintln!("error: {msg}");
                return ProcessExitCode::from(ExitCode::UsageError.as_u8());
            }
            let mode = match args.on {
                IssueOnArg::Comment => IssueEventMode::Comment,
                IssueOnArg::Label => IssueEventMode::Label,
                IssueOnArg::Closed => IssueEventMode::Closed,
                IssueOnArg::Assigned => IssueEventMode::Assigned,
            };
            let spec = WaitSpec {
                target: WaitTarget::Issue(mode),
                repo,
                issue_number: Some(args.number),
                since: args.since.clone(),
                exclude_author: args.exclude_author,
                added: args.added,
                removed: args.removed,
                timeout_secs,
                ..WaitSpec::default()
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Wait(Box::new(spec)),
                args.since,
                args.common.no_mux,
                args.common.progress,
                args.common.json,
                None,
            )
        }
        Command::Release(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let spec = WaitSpec {
                target: WaitTarget::Release,
                repo,
                tag: args.tag,
                timeout_secs,
                ..WaitSpec::default()
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Wait(Box::new(spec)),
                None,
                args.common.no_mux,
                args.common.progress,
                args.common.json,
                None,
            )
        }
        Command::Deploy(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let spec = WaitSpec {
                target: WaitTarget::Deploy,
                repo,
                environment: args.environment,
                sha: args.sha,
                timeout_secs,
                ..WaitSpec::default()
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Wait(Box::new(spec)),
                None,
                args.common.no_mux,
                args.common.progress,
                args.common.json,
                None,
            )
        }
        Command::Event(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            if let Err(msg) = validate_optional_cursor(&args.since) {
                eprintln!("error: {msg}");
                return ProcessExitCode::from(ExitCode::UsageError.as_u8());
            }
            let spec = WaitSpec {
                target: WaitTarget::Event,
                repo,
                event_key: Some(args.on),
                since: args.since.clone(),
                timeout_secs,
                ..WaitSpec::default()
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Wait(Box::new(spec)),
                args.since,
                args.common.no_mux,
                args.common.progress,
                args.common.json,
                None,
            )
        }
        Command::Watch(args) => {
            let repo = match resolve_repo(args.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            let spec = match build_watch_spec(&args, repo) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::UsageError.as_u8());
                }
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Watch(Box::new(spec)),
                args.since,
                args.no_mux,
                args.progress,
                args.json,
                args.inbox_file.as_deref(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn embeds_skill_and_all_seven_doc_topics() {
        assert!(docs::EMBEDDED_SKILL_MD.contains("name: wfg"));
        assert!(docs::EMBEDDED_SKILL_MD.contains("headSha"));
        assert!(docs::EMBEDDED_SKILL_MD.contains("nextCursor"));
        for slug in [
            "overview",
            "pr",
            "run",
            "watch",
            "self-hosting",
            "security",
            "exit-codes",
        ] {
            let topic = find_topic(slug).unwrap_or_else(|| panic!("missing doc topic {slug}"));
            assert!(topic.url.ends_with(slug));
            assert!(!topic.content.is_empty());
        }
        assert!(find_topic("nonexistent").is_none());
    }

    #[test]
    fn parses_pr_subcommand_forms_and_prs_file() {
        let cli = Cli::try_parse_from(["wfg", "pr", "42"]).expect("pr 42");
        if let Command::Pr(args) = cli.command {
            let spec = build_pr_spec(&args, "owner/repo".to_owned()).expect("spec");
            assert_eq!(spec.target, WaitTarget::Pr(PrMode::Ready));
            assert_eq!(spec.pr_numbers, vec![42]);
        } else {
            panic!("expected Pr");
        }

        let cli = Cli::try_parse_from(["wfg", "pr", "42", "ci", "--ignore", "Gate: *"])
            .expect("pr 42 ci");
        if let Command::Pr(args) = cli.command {
            let spec = build_pr_spec(&args, "owner/repo".to_owned()).expect("spec");
            assert_eq!(spec.target, WaitTarget::Pr(PrMode::Ci));
            assert_eq!(spec.ignore, vec!["Gate: *"]);
        } else {
            panic!("expected Pr");
        }

        let cli = Cli::try_parse_from(["wfg", "pr", "--prs", "42,43", "ready"]).expect("prs flag");
        if let Command::Pr(args) = cli.command {
            let spec = build_pr_spec(&args, "owner/repo".to_owned()).expect("spec");
            assert_eq!(spec.pr_numbers, vec![42, 43]);
            assert_eq!(spec.target, WaitTarget::Pr(PrMode::Ready));
        } else {
            panic!("expected Pr");
        }

        let dir = tempfile::TempDir::new().expect("tempdir");
        let list_path = dir.path().join("prs.txt");
        fs::write(&list_path, "# comment\n10, 11\n12 # inline\n").expect("write");
        let parsed = parse_prs_file(list_path.to_str().expect("utf8")).expect("parse prs file");
        assert_eq!(parsed, vec![10, 11, 12]);
    }

    #[test]
    fn saves_0600_creds_refuses_ghu_and_skips_symlink_skill_targets() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let home = dir.path().join("home");
        let xdg = home.join(".config");
        let paths = HostPaths::from_roots(&home, &xdg);

        let ghu_creds = Credentials {
            api_key: "ghu_should_never_persist".to_owned(),
            gateway_url: DEFAULT_GATEWAY_URL.to_owned(),
            key_id: None,
            login: None,
            mode: Some("hosted".to_owned()),
        };
        assert!(save_credentials_file(&paths.credentials_path, &ghu_creds).is_err());

        let good_creds = Credentials {
            api_key: "wfg_example_key".to_owned(),
            gateway_url: DEFAULT_GATEWAY_URL.to_owned(),
            key_id: Some("k1".to_owned()),
            login: Some("octocat".to_owned()),
            mode: Some("hosted".to_owned()),
        };
        save_credentials_file(&paths.credentials_path, &good_creds).expect("save ok");
        let meta = fs::symlink_metadata(&paths.credentials_path).expect("stat");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        // Make the Claude skill path a symlink and confirm install refuses to overwrite it.
        let decoys_dir = dir.path().join("decoy");
        fs::create_dir_all(&decoys_dir).expect("mkdir decoy");
        let decoy_file = decoys_dir.join("original.md");
        fs::write(&decoy_file, "do-not-overwrite").expect("write decoy");
        fs::create_dir_all(paths.claude_skill_path.parent().expect("parent")).expect("mkdir");
        symlink(&decoy_file, &paths.claude_skill_path).expect("symlink");

        let outcomes = install_skill_files(&paths);
        assert_eq!(outcomes[0].state, SkillState::Current);
        assert_eq!(outcomes[1].state, SkillState::Symlinked);
        assert_eq!(
            fs::read_to_string(&decoy_file).expect("read decoy"),
            "do-not-overwrite"
        );

        // Uninstall must remove non-symlink skill file and skip symlink.
        let (removed, skipped) = uninstall_files(&paths, true);
        assert!(
            removed
                .iter()
                .any(|p| p.ends_with(".agents/skills/wfg/SKILL.md"))
        );
        assert!(removed.iter().any(|p| p.ends_with("credentials.json")));
        assert_eq!(skipped.len(), 1);
    }

    #[test]
    fn doctor_detects_skill_drift_and_scro_env() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let home = dir.path().join("home");
        let xdg = home.join(".config");
        let paths = HostPaths::from_roots(&home, &xdg);

        let scro_env = xdg.join("scro").join("env");
        fs::create_dir_all(scro_env.parent().expect("parent")).expect("mkdir");
        fs::write(&scro_env, "# scro marker\n").expect("write");
        assert!(detect_scro(&paths).detected);

        let _ = install_skill_files(&paths);
        assert!(
            check_skill_drift(&paths)
                .iter()
                .all(|o| o.state == SkillState::Current)
        );

        fs::write(&paths.agents_skill_path, "drifted").expect("drift");
        let drift = check_skill_drift(&paths);
        assert_eq!(drift[0].state, SkillState::Drifted);
        assert_eq!(drift[1].state, SkillState::Current);
    }
}
