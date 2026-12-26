use crate::parse::{format_cursor, glob_match, parse_cursor};
use crate::{
    CiUntil, DigestBatch, IssueEventMode, PrMode, Verdict, VerdictOutput, WaitSpec, WaitTarget,
    WatchSpec, WfgEvent,
};

fn matches_since(since: Option<&str>, event_seq: u64) -> bool {
    let Some(raw) = since else {
        return true;
    };
    match parse_cursor(raw) {
        Ok(cursor_seq) => event_seq > cursor_seq,
        Err(_) => true,
    }
}

fn matches_exclude_author(excluded: &[String], actor: Option<&str>) -> bool {
    let Some(login) = actor else {
        return true;
    };
    !excluded.iter().any(|ex| ex.eq_ignore_ascii_case(login))
}

fn matches_ignore(ignore: &[String], context: Option<&str>) -> bool {
    let Some(ctx) = context else {
        return false;
    };
    ignore.iter().any(|pat| glob_match(pat, ctx))
}

fn verdict_from_event(
    verdict: Verdict,
    spec: &WaitSpec,
    event: &WfgEvent,
    reason: Option<String>,
) -> VerdictOutput {
    VerdictOutput {
        verdict,
        exit_code: verdict.default_exit_code().as_u8(),
        repo: spec.repo.clone(),
        target: spec.target_label(),
        head_sha: event.head_sha.clone(),
        cursor: Some(format_cursor(event.seq)),
        failing_checks: if matches!(verdict, Verdict::CiFailed) {
            event.context.clone().into_iter().collect()
        } else {
            Vec::new()
        },
        pending_checks: Vec::new(),
        unresolved_threads: if matches!(verdict, Verdict::ThreadsOpen) {
            Some(1)
        } else {
            None
        },
        reason,
        url: event.url.clone(),
        next_hint: None,
    }
}

/// Evaluate a single event against a `WaitSpec`, returning a terminal verdict when matched.
#[must_use]
pub fn evaluate_wait_event(spec: &WaitSpec, event: &WfgEvent) -> Option<VerdictOutput> {
    if !event.repo.eq_ignore_ascii_case(&spec.repo) {
        return None;
    }
    if !matches_since(spec.since.as_deref(), event.seq) {
        return None;
    }

    if let Some(pinned_head) = &spec.head
        && !spec.follow_head
        && let Some(event_sha) = &event.head_sha
        && event.event == "pull_request"
        && event.action.as_deref() == Some("synchronize")
        && event_sha != pinned_head
    {
        return Some(verdict_from_event(
            Verdict::Superseded,
            spec,
            event,
            Some(format!("head moved from {pinned_head} to {event_sha}")),
        ));
    }

    match spec.target {
        WaitTarget::Pr(mode) => evaluate_pr_event(spec, mode, event),
        WaitTarget::Run => evaluate_run_event(spec, event),
        WaitTarget::Status => evaluate_status_event(spec, event),
        WaitTarget::Issue(mode) => evaluate_issue_event(spec, mode, event),
        WaitTarget::Release => {
            if event.event != "release" {
                return None;
            }
            if let Some(tag) = &spec.tag
                && event.marker.as_deref() != Some(tag.as_str())
                && event.context.as_deref() != Some(tag.as_str())
            {
                return None;
            }
            Some(verdict_from_event(
                Verdict::EventMatched,
                spec,
                event,
                event.action.clone(),
            ))
        }
        WaitTarget::Deploy => {
            if event.event != "deployment_status" && event.event != "deployment" {
                return None;
            }
            if let Some(env) = &spec.environment
                && event.context.as_deref() != Some(env.as_str())
            {
                return None;
            }
            if let Some(sha) = &spec.sha
                && event.head_sha.as_deref() != Some(sha.as_str())
            {
                return None;
            }
            match event.state.as_deref() {
                Some("success") => Some(verdict_from_event(Verdict::Deployed, spec, event, None)),
                Some("failure") | Some("error") => Some(verdict_from_event(
                    Verdict::CiFailed,
                    spec,
                    event,
                    event.state.clone(),
                )),
                Some("waiting") | Some("pending") => Some(verdict_from_event(
                    Verdict::PendingDeployment,
                    spec,
                    event,
                    event.state.clone(),
                )),
                _ => None,
            }
        }
        WaitTarget::Event => {
            let key = spec.event_key.as_deref().unwrap_or("*");
            let candidate = match &event.action {
                Some(action) => format!("{}.{action}", event.event),
                None => event.event.clone(),
            };
            if glob_match(key, &candidate) || glob_match(key, &event.event) {
                Some(verdict_from_event(
                    Verdict::EventMatched,
                    spec,
                    event,
                    Some(candidate),
                ))
            } else {
                None
            }
        }
    }
}

fn evaluate_pr_event(spec: &WaitSpec, mode: PrMode, event: &WfgEvent) -> Option<VerdictOutput> {
    if !spec.pr_numbers.is_empty()
        && !event
            .pr_numbers
            .iter()
            .any(|pr| spec.pr_numbers.contains(pr))
    {
        return None;
    }

    match mode {
        PrMode::Ready | PrMode::Ci => {
            if matches_ignore(&spec.ignore, event.context.as_deref()) {
                return None;
            }
            if event.event == "pull_request" && event.action.as_deref() == Some("closed") {
                let verdict = if event.state.as_deref() == Some("merged") {
                    Verdict::Merged
                } else {
                    Verdict::ClosedUnmerged
                };
                return Some(verdict_from_event(
                    verdict,
                    spec,
                    event,
                    event.state.clone(),
                ));
            }
            if event.event == "check_run" || event.event == "check_suite" {
                match event.conclusion.as_deref() {
                    Some("failure") | Some("timed_out") | Some("action_required") => {
                        if matches!(spec.until, CiUntil::Complete) && !spec.fail_fast {
                            return Some(verdict_from_event(
                                Verdict::Complete,
                                spec,
                                event,
                                event.conclusion.clone(),
                            ));
                        }
                        return Some(verdict_from_event(
                            Verdict::CiFailed,
                            spec,
                            event,
                            event.conclusion.clone(),
                        ));
                    }
                    Some("success") => {
                        let v = if mode == PrMode::Ready {
                            Verdict::Ready
                        } else if matches!(spec.until, CiUntil::Complete) {
                            Verdict::Complete
                        } else {
                            Verdict::Green
                        };
                        return Some(verdict_from_event(v, spec, event, None));
                    }
                    _ => return None,
                }
            }
            if event.event == "wfg_verdict" {
                return match event.state.as_deref() {
                    Some("CONFLICTING") => Some(verdict_from_event(
                        Verdict::Conflicting,
                        spec,
                        event,
                        event.marker.clone(),
                    )),
                    Some("THREADS_OPEN") if !spec.allow_threads => Some(verdict_from_event(
                        Verdict::ThreadsOpen,
                        spec,
                        event,
                        event.marker.clone(),
                    )),
                    Some("READY") => Some(verdict_from_event(
                        Verdict::Ready,
                        spec,
                        event,
                        event.marker.clone(),
                    )),
                    _ => None,
                };
            }
            None
        }
        PrMode::Review => {
            if event.event != "pull_request_review" {
                return None;
            }
            if !matches_exclude_author(&spec.exclude_author, event.actor.as_deref()) {
                return None;
            }
            if let Some(reviewer) = &spec.reviewer
                && event.actor.as_deref().map(str::to_ascii_lowercase)
                    != Some(reviewer.to_ascii_lowercase())
            {
                return None;
            }
            let verdict = match event.state.as_deref() {
                Some("changes_requested") => Verdict::ChangesRequested,
                _ => Verdict::Reviewed,
            };
            Some(verdict_from_event(
                verdict,
                spec,
                event,
                event.state.clone(),
            ))
        }
        PrMode::Comment => {
            if event.event != "issue_comment" && event.event != "pull_request_review_comment" {
                return None;
            }
            if !matches_exclude_author(&spec.exclude_author, event.actor.as_deref()) {
                return None;
            }
            if let Some(marker) = &spec.marker
                && !event
                    .marker
                    .as_deref()
                    .is_some_and(|m| m.contains(marker.as_str()))
            {
                return None;
            }
            Some(verdict_from_event(
                Verdict::Commented,
                spec,
                event,
                event.actor.clone(),
            ))
        }
        PrMode::Label => {
            if event.event != "pull_request" {
                return None;
            }
            let action = event.action.as_deref()?;
            let label = event.label.as_deref()?;
            if action == "labeled"
                && (spec.added.is_empty() || spec.added.iter().any(|l| l == label))
            {
                return Some(verdict_from_event(
                    Verdict::LabelMatched,
                    spec,
                    event,
                    Some(format!("+{label}")),
                ));
            }
            if action == "unlabeled"
                && (spec.removed.is_empty() || spec.removed.iter().any(|l| l == label))
            {
                return Some(verdict_from_event(
                    Verdict::LabelMatched,
                    spec,
                    event,
                    Some(format!("-{label}")),
                ));
            }
            None
        }
        PrMode::Queue => {
            if event.event == "merge_group" || event.event == "pull_request" {
                return match event.action.as_deref() {
                    Some("merged") => Some(verdict_from_event(Verdict::Merged, spec, event, None)),
                    Some("dequeued") => Some(verdict_from_event(
                        Verdict::Ejected,
                        spec,
                        event,
                        event.state.clone(),
                    )),
                    Some("closed") if event.state.as_deref() == Some("merged") => {
                        Some(verdict_from_event(Verdict::Merged, spec, event, None))
                    }
                    Some("closed") => Some(verdict_from_event(
                        Verdict::ClosedUnmerged,
                        spec,
                        event,
                        None,
                    )),
                    _ => None,
                };
            }
            None
        }
        PrMode::Closed => {
            if event.event != "pull_request" || event.action.as_deref() != Some("closed") {
                return None;
            }
            let verdict = if event.state.as_deref() == Some("merged") {
                Verdict::Merged
            } else {
                Verdict::ClosedUnmerged
            };
            Some(verdict_from_event(
                verdict,
                spec,
                event,
                event.state.clone(),
            ))
        }
    }
}

fn evaluate_run_event(spec: &WaitSpec, event: &WfgEvent) -> Option<VerdictOutput> {
    if event.event != "workflow_run" {
        return None;
    }
    if let Some(run_id) = spec.run_id
        && event.run_id != Some(run_id)
    {
        return None;
    }
    if let Some(attempt) = spec.attempt
        && event.run_attempt != Some(attempt)
    {
        return None;
    }
    if let Some(sha) = &spec.sha
        && event.head_sha.as_deref() != Some(sha.as_str())
    {
        return None;
    }
    if let Some(wf) = &spec.workflow
        && event.context.as_deref() != Some(wf.as_str())
    {
        return None;
    }
    if event.action.as_deref() != Some("completed") {
        return None;
    }
    match event.conclusion.as_deref() {
        Some("success") => Some(verdict_from_event(Verdict::Green, spec, event, None)),
        Some("cancelled") if matches!(spec.until, CiUntil::Complete) => {
            Some(verdict_from_event(Verdict::Complete, spec, event, None))
        }
        Some(other) => Some(verdict_from_event(
            Verdict::CiFailed,
            spec,
            event,
            Some(other.to_owned()),
        )),
        None => Some(verdict_from_event(Verdict::Complete, spec, event, None)),
    }
}

fn evaluate_status_event(spec: &WaitSpec, event: &WfgEvent) -> Option<VerdictOutput> {
    if event.event != "status" {
        return None;
    }
    if let Some(sha) = &spec.sha
        && event.head_sha.as_deref() != Some(sha.as_str())
    {
        return None;
    }
    if let Some(ctx_pat) = &spec.context
        && !event
            .context
            .as_deref()
            .is_some_and(|c| glob_match(ctx_pat, c))
    {
        return None;
    }
    match event.state.as_deref() {
        Some("success") => Some(verdict_from_event(Verdict::Green, spec, event, None)),
        Some("failure") | Some("error") => Some(verdict_from_event(
            Verdict::CiFailed,
            spec,
            event,
            event.state.clone(),
        )),
        _ => None,
    }
}

fn evaluate_issue_event(
    spec: &WaitSpec,
    mode: IssueEventMode,
    event: &WfgEvent,
) -> Option<VerdictOutput> {
    if let Some(issue_no) = spec.issue_number
        && !event.pr_numbers.is_empty()
        && !event.pr_numbers.contains(&issue_no)
    {
        return None;
    }
    match mode {
        IssueEventMode::Comment => {
            if event.event != "issue_comment" {
                return None;
            }
            if !matches_exclude_author(&spec.exclude_author, event.actor.as_deref()) {
                return None;
            }
            Some(verdict_from_event(
                Verdict::Commented,
                spec,
                event,
                event.actor.clone(),
            ))
        }
        IssueEventMode::Label => {
            if event.event != "issues" {
                return None;
            }
            let action = event.action.as_deref()?;
            let label = event.label.as_deref()?;
            if (action == "labeled"
                && (spec.added.is_empty() || spec.added.iter().any(|l| l == label)))
                || (action == "unlabeled"
                    && (spec.removed.is_empty() || spec.removed.iter().any(|l| l == label)))
            {
                return Some(verdict_from_event(
                    Verdict::LabelMatched,
                    spec,
                    event,
                    Some(format!("{action}:{label}")),
                ));
            }
            None
        }
        IssueEventMode::Closed => {
            if event.event == "issues" && event.action.as_deref() == Some("closed") {
                return Some(verdict_from_event(
                    Verdict::ClosedUnmerged,
                    spec,
                    event,
                    event.state.clone(),
                ));
            }
            None
        }
        IssueEventMode::Assigned => {
            if event.event == "issues" && event.action.as_deref() == Some("assigned") {
                return Some(verdict_from_event(
                    Verdict::EventMatched,
                    spec,
                    event,
                    event.actor.clone(),
                ));
            }
            None
        }
    }
}

/// Check whether a watch subscription accepts the given event.
#[must_use]
pub fn event_matches_watch(spec: &WatchSpec, event: &WfgEvent) -> bool {
    if !event.repo.eq_ignore_ascii_case(&spec.repo) {
        return false;
    }
    if !matches_since(spec.since.as_deref(), event.seq) {
        return false;
    }
    if spec.ignore_bots && event.actor_is_bot {
        return false;
    }
    if !spec.prs.is_empty() && !event.pr_numbers.iter().any(|pr| spec.prs.contains(pr)) {
        return false;
    }
    true
}

/// Check whether an event matches any `--urgent-on` pattern.
#[must_use]
pub fn is_urgent_event(spec: &WatchSpec, event: &WfgEvent) -> bool {
    if spec.urgent_on.is_empty() {
        return false;
    }
    let key = match &event.action {
        Some(action) => format!("{}.{action}", event.event),
        None => event.event.clone(),
    };
    spec.urgent_on
        .iter()
        .any(|pat| glob_match(pat, &key) || glob_match(pat, &event.event))
}

#[must_use]
pub fn build_digest_batch(
    repo: &str,
    cursor: Option<String>,
    window_start: &str,
    window_end: &str,
    events: Vec<WfgEvent>,
    urgent: bool,
    suppressed_count: u64,
) -> DigestBatch {
    let max_seq = events.iter().map(|e| e.seq).max().unwrap_or(0);
    let summary = format!("{} event(s) collected", events.len());
    DigestBatch {
        repo: repo.to_owned(),
        cursor,
        next_cursor: format_cursor(max_seq),
        window_start: window_start.to_owned(),
        window_end: window_end.to_owned(),
        summary,
        event_count: events.len(),
        events,
        urgent,
        suppressed_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(seq: u64, event: &str, action: Option<&str>) -> WfgEvent {
        WfgEvent {
            seq,
            delivery_id: format!("d-{seq}"),
            repo: "owner/repo".to_owned(),
            event: event.to_owned(),
            action: action.map(str::to_owned),
            received_at: "2026-12-26T00:00:00Z".to_owned(),
            pr_numbers: vec![42],
            head_sha: Some("aaa111".to_owned()),
            run_id: Some(10),
            run_attempt: Some(1),
            actor: Some("reviewer".to_owned()),
            actor_is_bot: false,
            state: None,
            conclusion: Some("success".to_owned()),
            context: Some("CI / test".to_owned()),
            label: None,
            marker: None,
            url: None,
        }
    }

    #[test]
    fn evaluates_pr_ci_with_ignore_glob_and_superseded_head() {
        let mut spec = WaitSpec {
            target: WaitTarget::Pr(PrMode::Ci),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            head: Some("oldsha".to_owned()),
            ignore: vec!["Gate: *".to_owned()],
            ..WaitSpec::default()
        };

        let mut ignored = sample_event(1, "check_run", Some("completed"));
        ignored.context = Some("Gate: Preview".to_owned());
        assert!(evaluate_wait_event(&spec, &ignored).is_none());

        let mut sync = sample_event(2, "pull_request", Some("synchronize"));
        sync.head_sha = Some("newsha".to_owned());
        let sup = evaluate_wait_event(&spec, &sync).expect("superseded");
        assert_eq!(sup.verdict, Verdict::Superseded);
        assert_eq!(sup.exit_code, 5);

        spec.follow_head = true;
        assert!(evaluate_wait_event(&spec, &sync).is_none());
    }

    #[test]
    fn evaluates_watch_filters_and_urgent_patterns() {
        let spec = WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            since: Some("seq_5".to_owned()),
            ignore_bots: true,
            urgent_on: vec!["pull_request.closed".to_owned()],
            ..WatchSpec::default()
        };
        let old = sample_event(5, "pull_request", Some("closed"));
        assert!(!event_matches_watch(&spec, &old));

        let mut bot = sample_event(6, "issue_comment", Some("created"));
        bot.actor_is_bot = true;
        assert!(!event_matches_watch(&spec, &bot));

        let human = sample_event(7, "pull_request", Some("closed"));
        assert!(event_matches_watch(&spec, &human));
        assert!(is_urgent_event(&spec, &human));
    }
}
