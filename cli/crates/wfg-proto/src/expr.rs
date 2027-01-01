use std::collections::{BTreeSet, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::parse::{MAX_QUIET_SECS, MIN_QUIET_SECS, parse_duration_secs, parse_quiet_stream};
use crate::{ProtoError, QuietStream};

pub const COMPOSITE_MAX_DEPTH: usize = 8;
pub const COMPOSITE_MAX_LEAVES: usize = 16;
pub const COMPOSITE_MAX_TARGETS: usize = 16;
pub const COMPOSITE_MAX_TIMERS: usize = 8;
pub const COMPOSITE_MIN_DURATION_MS: u64 = 1_000;
pub const COMPOSITE_MAX_DURATION_MS: u64 = 259_200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClauseValue {
    True,
    False,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClauseResult {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    pub predicate: String,
    pub value: ClauseValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReviewState {
    Approved,
    ChangesRequested,
    Commented,
    Dismissed,
    Pending,
}

impl ReviewState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "APPROVED",
            Self::ChangesRequested => "CHANGES_REQUESTED",
            Self::Commented => "COMMENTED",
            Self::Dismissed => "DISMISSED",
            Self::Pending => "PENDING",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeadlineOtherwise {
    Wake,
    Fail,
}

impl DeadlineOtherwise {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wake => "wake",
            Self::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "predicate", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompositeLeafPredicate {
    #[serde(rename_all = "camelCase")]
    CiGreen {
        #[serde(skip_serializing_if = "Option::is_none")]
        except: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        await_check: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fail_fast: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        startup_grace_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cancel_grace_ms: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    CiFailed {
        #[serde(skip_serializing_if = "Option::is_none")]
        except: Option<Vec<String>>,
    },
    #[serde(rename_all = "camelCase")]
    CiComplete {
        #[serde(skip_serializing_if = "Option::is_none")]
        except: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        startup_grace_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cancel_grace_ms: Option<u64>,
    },
    ThreadsResolved,
    ThreadsOpen,
    #[serde(rename_all = "camelCase")]
    ReviewApproved {
        #[serde(skip_serializing_if = "Option::is_none")]
        author: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        marker: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    ReviewChangesRequested {
        #[serde(skip_serializing_if = "Option::is_none")]
        author: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        marker: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    ReviewSubmitted {
        #[serde(skip_serializing_if = "Option::is_none")]
        author: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        marker: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        state: Option<ReviewState>,
    },
    #[serde(rename_all = "camelCase")]
    CommentNew {
        #[serde(skip_serializing_if = "Option::is_none")]
        author: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        marker: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Quiet {
        stream: QuietStream,
        seconds: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
    },
    LabelPresent {
        label: String,
    },
    LabelAbsent {
        label: String,
    },
    LabelAdded {
        label: String,
    },
    LabelRemoved {
        label: String,
    },
    Draft,
    Mergeable,
    Merged,
    Closed,
    Queue,
}

impl CompositeLeafPredicate {
    #[must_use]
    pub const fn predicate_name(&self) -> &'static str {
        match self {
            Self::CiGreen { .. } => "ci_green",
            Self::CiFailed { .. } => "ci_failed",
            Self::CiComplete { .. } => "ci_complete",
            Self::ThreadsResolved => "threads_resolved",
            Self::ThreadsOpen => "threads_open",
            Self::ReviewApproved { .. } => "review_approved",
            Self::ReviewChangesRequested { .. } => "review_changes_requested",
            Self::ReviewSubmitted { .. } => "review_submitted",
            Self::CommentNew { .. } => "comment_new",
            Self::Quiet { .. } => "quiet",
            Self::LabelPresent { .. } => "label_present",
            Self::LabelAbsent { .. } => "label_absent",
            Self::LabelAdded { .. } => "label_added",
            Self::LabelRemoved { .. } => "label_removed",
            Self::Draft => "draft",
            Self::Mergeable => "mergeable",
            Self::Merged => "merged",
            Self::Closed => "closed",
            Self::Queue => "queue",
        }
    }

    #[must_use]
    pub const fn is_occurrence_only(&self) -> bool {
        matches!(
            self,
            Self::CommentNew { .. }
                | Self::ReviewSubmitted { .. }
                | Self::LabelAdded { .. }
                | Self::LabelRemoved { .. }
                | Self::Quiet { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum CompositeExpr {
    #[serde(rename_all = "camelCase")]
    Leaf {
        id: String,
        pr_number: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        follow_head: Option<bool>,
        spec: CompositeLeafPredicate,
    },
    AllOf {
        children: Vec<CompositeExpr>,
    },
    Either {
        children: Vec<CompositeExpr>,
    },
    Negate {
        child: Box<CompositeExpr>,
    },
    Sequence {
        stages: Vec<CompositeExpr>,
    },
    #[serde(rename_all = "camelCase")]
    HoldFor {
        id: String,
        duration_ms: u64,
        child: Box<CompositeExpr>,
    },
    #[serde(rename_all = "camelCase")]
    Deadline {
        id: String,
        within_ms: u64,
        otherwise: DeadlineOtherwise,
        child: Box<CompositeExpr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompositeTarget {
    pub version: u8,
    pub expr: CompositeExpr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_head: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_pr_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl CompositeTarget {
    #[must_use]
    pub fn referenced_prs(&self) -> Vec<u64> {
        let mut prs = BTreeSet::new();
        collect_prs(&self.expr, &mut prs);
        prs.into_iter().collect()
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
    pub default_pr_number: Option<u64>,
    pub head_sha: Option<String>,
    pub follow_head: bool,
    pub since_seq: Option<u64>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExprError {
    pub message: String,
    pub offset: Option<usize>,
}

impl ExprError {
    fn new(message: impl Into<String>, offset: Option<usize>) -> Self {
        Self {
            message: message.into(),
            offset,
        }
    }
}

impl fmt::Display for ExprError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.offset {
            Some(pos) => write!(f, "{} (at column {})", self.message, pos + 1),
            None => write!(f, "{}", self.message),
        }
    }
}

impl std::error::Error for ExprError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimerSummary {
    pub id: String,
    pub kind: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExprAnalysis {
    pub canonical: String,
    pub referenced_prs: Vec<u64>,
    pub leaf_ids: Vec<String>,
    pub timers: Vec<TimerSummary>,
    pub depth: usize,
    pub leaf_count: usize,
    pub distinct_targets: usize,
    pub estimated_snapshot_reads: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    LParen,
    RParen,
    Comma,
    Word(String),
    Str(String),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    offset: usize,
}

fn lex(input: &str) -> Result<Vec<Token>, ExprError> {
    let mut tokens = Vec::new();
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut i = 0;

    while i < chars.len() {
        let (offset, ch) = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    offset,
                });
                i += 1;
            }
            ')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    offset,
                });
                i += 1;
            }
            ',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    offset,
                });
                i += 1;
            }
            '"' | '\'' => {
                let quote = ch;
                let mut val = String::new();
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    let (_, c) = chars[i];
                    if c == '\\' {
                        i += 1;
                        if i >= chars.len() {
                            return Err(ExprError::new(
                                "unterminated escape sequence",
                                Some(offset),
                            ));
                        }
                        let (_, escaped) = chars[i];
                        match escaped {
                            '\\' | '"' | '\'' => val.push(escaped),
                            other => {
                                val.push('\\');
                                val.push(other);
                            }
                        }
                        i += 1;
                        continue;
                    }
                    if c == quote {
                        closed = true;
                        i += 1;
                        break;
                    }
                    val.push(c);
                    i += 1;
                }
                if !closed {
                    return Err(ExprError::new("unterminated quoted string", Some(offset)));
                }
                if val.is_empty() {
                    return Err(ExprError::new("empty quoted string", Some(offset)));
                }
                tokens.push(Token {
                    kind: TokenKind::Str(val),
                    offset,
                });
            }
            _ => {
                let start = offset;
                let mut end = offset + ch.len_utf8();
                i += 1;
                while i < chars.len() {
                    let (next_off, next_ch) = chars[i];
                    if next_ch.is_whitespace() || matches!(next_ch, '(' | ')' | ',' | '"' | '\'') {
                        break;
                    }
                    end = next_off + next_ch.len_utf8();
                    i += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Word(input[start..end].to_owned()),
                    offset: start,
                });
            }
        }
    }

    Ok(tokens)
}

struct IdGenerator {
    used: HashSet<String>,
    hold_counter: usize,
    deadline_counter: usize,
}

impl IdGenerator {
    fn new() -> Self {
        Self {
            used: HashSet::new(),
            hold_counter: 0,
            deadline_counter: 0,
        }
    }

    fn next_leaf_id(&mut self, pr_number: u64, predicate: &str) -> String {
        let base = format!("pr{pr_number}_{predicate}");
        if self.used.insert(base.clone()) {
            return base;
        }
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{base}_{suffix}");
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
            suffix += 1;
        }
    }

    fn next_hold_id(&mut self) -> String {
        loop {
            self.hold_counter += 1;
            let candidate = format!("hold_{}", self.hold_counter);
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }

    fn next_deadline_id(&mut self) -> String {
        loop {
            self.deadline_counter += 1;
            let candidate = format!("deadline_{}", self.deadline_counter);
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    default_pr: Option<u64>,
    ids: IdGenerator,
}

impl Parser {
    fn new(tokens: Vec<Token>, default_pr: Option<u64>) -> Self {
        Self {
            tokens,
            pos: 0,
            default_pr,
            ids: IdGenerator::new(),
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_offset(&self) -> Option<usize> {
        self.peek().map(|t| t.offset)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn peek_is_keyword(&self, kw: &str) -> bool {
        matches!(
            self.peek().map(|t| &t.kind),
            Some(TokenKind::Word(w)) if w.eq_ignore_ascii_case(kw)
        )
    }

    fn consume_keyword(&mut self, kw: &str) -> bool {
        if self.peek_is_keyword(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_value(&mut self, label: &str) -> Result<(String, usize), ExprError> {
        match self.next() {
            Some(Token {
                kind: TokenKind::Word(v) | TokenKind::Str(v),
                offset,
            }) => Ok((v, offset)),
            Some(tok) => Err(ExprError::new(
                format!("expected {label}"),
                Some(tok.offset),
            )),
            None => Err(ExprError::new(
                format!("unexpected end of expression while expecting {label}"),
                None,
            )),
        }
    }

    fn expect_duration_ms(&mut self, label: &str) -> Result<u64, ExprError> {
        let (raw, offset) = self.expect_value(label)?;
        let secs =
            parse_duration_secs(&raw).map_err(|e| ExprError::new(e.to_string(), Some(offset)))?;
        let ms = secs
            .checked_mul(1_000)
            .ok_or_else(|| ExprError::new(format!("duration '{raw}' overflows"), Some(offset)))?;
        if !(COMPOSITE_MIN_DURATION_MS..=COMPOSITE_MAX_DURATION_MS).contains(&ms) {
            return Err(ExprError::new(
                format!("duration '{raw}' out of range (expected 1s..=72h)"),
                Some(offset),
            ));
        }
        Ok(ms)
    }

    fn parse_value_list(&mut self, label: &str) -> Result<Vec<String>, ExprError> {
        let (first, _) = self.expect_value(label)?;
        let mut items = vec![first];
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
            self.pos += 1;
            let (next_val, _) = self.expect_value(label)?;
            items.push(next_val);
        }
        Ok(items)
    }

    // Precedence (lowest to highest):
    // 1. then
    // 2. within <dur> [otherwise wake|fail]
    // 3. or
    // 4. and
    // 5. not
    // 6. <primary> [for <dur>]
    // 7. ( <expr> ) | <clause>
    fn parse_sequence(&mut self) -> Result<CompositeExpr, ExprError> {
        let first = self.parse_deadline()?;
        let mut stages = vec![first];
        while self.consume_keyword("then") {
            stages.push(self.parse_deadline()?);
        }
        if stages.len() == 1 {
            Ok(stages.pop().expect("single stage exists"))
        } else {
            Ok(CompositeExpr::Sequence { stages })
        }
    }

    fn parse_deadline(&mut self) -> Result<CompositeExpr, ExprError> {
        let child = self.parse_or()?;
        if self.consume_keyword("within") {
            let within_ms = self.expect_duration_ms("deadline duration (e.g. 30m)")?;
            let otherwise = if self.consume_keyword("otherwise") {
                let (mode, offset) = self.expect_value("deadline fallback ('wake' or 'fail')")?;
                match mode.to_ascii_lowercase().as_str() {
                    "wake" => DeadlineOtherwise::Wake,
                    "fail" => DeadlineOtherwise::Fail,
                    other => {
                        return Err(ExprError::new(
                            format!("invalid otherwise mode '{other}' (expected 'wake' or 'fail')"),
                            Some(offset),
                        ));
                    }
                }
            } else {
                DeadlineOtherwise::Fail
            };
            let id = self.ids.next_deadline_id();
            Ok(CompositeExpr::Deadline {
                id,
                within_ms,
                otherwise,
                child: Box::new(child),
            })
        } else {
            Ok(child)
        }
    }

    fn parse_or(&mut self) -> Result<CompositeExpr, ExprError> {
        let first = self.parse_and()?;
        let mut children = vec![first];
        while self.consume_keyword("or") {
            children.push(self.parse_and()?);
        }
        if children.len() == 1 {
            Ok(children.pop().expect("single child exists"))
        } else {
            Ok(CompositeExpr::Either { children })
        }
    }

    fn parse_and(&mut self) -> Result<CompositeExpr, ExprError> {
        let first = self.parse_not()?;
        let mut children = vec![first];
        while self.consume_keyword("and") {
            children.push(self.parse_not()?);
        }
        if children.len() == 1 {
            Ok(children.pop().expect("single child exists"))
        } else {
            Ok(CompositeExpr::AllOf { children })
        }
    }

    fn parse_not(&mut self) -> Result<CompositeExpr, ExprError> {
        if self.consume_keyword("not") {
            let child = self.parse_not()?;
            Ok(CompositeExpr::Negate {
                child: Box::new(child),
            })
        } else {
            self.parse_hold()
        }
    }

    fn parse_hold(&mut self) -> Result<CompositeExpr, ExprError> {
        let primary = self.parse_primary()?;
        if self.consume_keyword("for") {
            let duration_ms = self.expect_duration_ms("hold duration (e.g. 2m)")?;
            let id = self.ids.next_hold_id();
            Ok(CompositeExpr::HoldFor {
                id,
                duration_ms,
                child: Box::new(primary),
            })
        } else {
            Ok(primary)
        }
    }

    fn parse_primary(&mut self) -> Result<CompositeExpr, ExprError> {
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
            let open_off = self.next().map(|t| t.offset);
            let expr = self.parse_sequence()?;
            if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                return Err(ExprError::new("missing closing ')'", open_off));
            }
            self.pos += 1;
            return Ok(expr);
        }
        self.parse_clause()
    }

    fn parse_clause(&mut self) -> Result<CompositeExpr, ExprError> {
        let start_offset = self.peek_offset();
        let pr_number = if self.consume_keyword("pr") {
            let (raw_num, num_off) = self.expect_value("PR number")?;
            let n: u64 = raw_num.parse().map_err(|_| {
                ExprError::new(format!("invalid PR number '{raw_num}'"), Some(num_off))
            })?;
            if n == 0 {
                return Err(ExprError::new("PR number must be positive", Some(num_off)));
            }
            n
        } else {
            self.default_pr.ok_or_else(|| {
                ExprError::new(
                    "missing PR number (prefix clause with `pr <n>` or pass --pr <n>)",
                    start_offset,
                )
            })?
        };

        let (kw_raw, kw_off) = self.expect_value("clause predicate")?;
        let kw = kw_raw.to_ascii_lowercase();

        let spec = match kw.as_str() {
            "ci" => {
                let (state_raw, state_off) =
                    self.expect_value("'green', 'failed', or 'complete'")?;
                let ci_state = state_raw.to_ascii_lowercase();
                let mut except: Vec<String> = Vec::new();
                let mut await_check: Vec<String> = Vec::new();
                let mut fail_fast = false;

                loop {
                    if self.consume_keyword("except") {
                        except.extend(self.parse_value_list("check glob pattern")?);
                    } else if ci_state == "green" && self.consume_keyword("await-check") {
                        await_check.extend(self.parse_value_list("check glob pattern")?);
                    } else if ci_state == "green" && self.consume_keyword("fail-fast") {
                        fail_fast = true;
                    } else {
                        break;
                    }
                }

                let except = if except.is_empty() {
                    None
                } else {
                    Some(except)
                };
                match ci_state.as_str() {
                    "green" => CompositeLeafPredicate::CiGreen {
                        except,
                        await_check: if await_check.is_empty() {
                            None
                        } else {
                            Some(await_check)
                        },
                        fail_fast: if fail_fast { Some(true) } else { None },
                        startup_grace_ms: None,
                        cancel_grace_ms: None,
                    },
                    "failed" => CompositeLeafPredicate::CiFailed { except },
                    "complete" => CompositeLeafPredicate::CiComplete {
                        except,
                        startup_grace_ms: None,
                        cancel_grace_ms: None,
                    },
                    other => {
                        return Err(ExprError::new(
                            format!(
                                "invalid ci predicate '{other}' (expected green, failed, or complete)"
                            ),
                            Some(state_off),
                        ));
                    }
                }
            }
            "threads" => {
                let (mode, mode_off) = self.expect_value("'resolved' or 'open'")?;
                match mode.to_ascii_lowercase().as_str() {
                    "resolved" => CompositeLeafPredicate::ThreadsResolved,
                    "open" => CompositeLeafPredicate::ThreadsOpen,
                    other => {
                        return Err(ExprError::new(
                            format!(
                                "invalid threads predicate '{other}' (expected resolved or open)"
                            ),
                            Some(mode_off),
                        ));
                    }
                }
            }
            "review" => {
                let mode = if self.consume_keyword("approved") {
                    "approved"
                } else if self.consume_keyword("changes-requested") {
                    "changes-requested"
                } else {
                    let _ = self.consume_keyword("new");
                    "new"
                };
                let filters = self.parse_actor_and_marker_filters()?;
                match mode {
                    "approved" => CompositeLeafPredicate::ReviewApproved {
                        author: filters.author,
                        exclude_author: filters.exclude_author,
                        marker: filters.marker,
                    },
                    "changes-requested" => CompositeLeafPredicate::ReviewChangesRequested {
                        author: filters.author,
                        exclude_author: filters.exclude_author,
                        marker: filters.marker,
                    },
                    _ => CompositeLeafPredicate::ReviewSubmitted {
                        author: filters.author,
                        exclude_author: filters.exclude_author,
                        marker: filters.marker,
                        state: None,
                    },
                }
            }
            "comment" => {
                let _ = self.consume_keyword("new");
                let filters = self.parse_actor_and_marker_filters()?;
                CompositeLeafPredicate::CommentNew {
                    author: filters.author,
                    exclude_author: filters.exclude_author,
                    marker: filters.marker,
                }
            }
            "quiet" => {
                let (stream_raw, stream_off) =
                    self.expect_value("quiet stream (review|comments|checks|all)")?;
                let stream = parse_quiet_stream(&stream_raw)
                    .map_err(|e| ExprError::new(e.to_string(), Some(stream_off)))?;
                if !self.consume_keyword("for") {
                    return Err(ExprError::new(
                        "quiet clause requires `for <duration>` (e.g. `quiet review for 2m`)",
                        self.peek_offset(),
                    ));
                }
                let (dur_raw, dur_off) = self.expect_value("quiet duration (e.g. 2m)")?;
                let seconds = parse_duration_secs(&dur_raw)
                    .map_err(|e| ExprError::new(e.to_string(), Some(dur_off)))?;
                if !(MIN_QUIET_SECS..=MAX_QUIET_SECS).contains(&seconds) {
                    return Err(ExprError::new(
                        format!(
                            "quiet duration '{dur_raw}' out of range (expected {MIN_QUIET_SECS}s..={MAX_QUIET_SECS}s)"
                        ),
                        Some(dur_off),
                    ));
                }
                let mut exclude_author: Vec<String> = Vec::new();
                while self.consume_keyword("exclude") {
                    exclude_author.extend(self.parse_value_list("actor name")?);
                }
                CompositeLeafPredicate::Quiet {
                    stream,
                    seconds,
                    exclude_author: if exclude_author.is_empty() {
                        None
                    } else {
                        Some(exclude_author)
                    },
                }
            }
            "label" => {
                let (mode, mode_off) =
                    self.expect_value("'present', 'absent', 'added', or 'removed'")?;
                let (label, _) = self.expect_value("label name")?;
                match mode.to_ascii_lowercase().as_str() {
                    "present" => CompositeLeafPredicate::LabelPresent { label },
                    "absent" => CompositeLeafPredicate::LabelAbsent { label },
                    "added" => CompositeLeafPredicate::LabelAdded { label },
                    "removed" => CompositeLeafPredicate::LabelRemoved { label },
                    other => {
                        return Err(ExprError::new(
                            format!(
                                "invalid label mode '{other}' (expected present, absent, added, or removed)"
                            ),
                            Some(mode_off),
                        ));
                    }
                }
            }
            "draft" => CompositeLeafPredicate::Draft,
            "mergeable" => CompositeLeafPredicate::Mergeable,
            "merged" => CompositeLeafPredicate::Merged,
            "closed" => CompositeLeafPredicate::Closed,
            "queue" => CompositeLeafPredicate::Queue,
            other => {
                return Err(ExprError::new(
                    format!("unknown clause predicate '{other}'"),
                    Some(kw_off),
                ));
            }
        };

        let id = self.ids.next_leaf_id(pr_number, spec.predicate_name());
        Ok(CompositeExpr::Leaf {
            id,
            pr_number,
            head_sha: None,
            follow_head: None,
            spec,
        })
    }

    fn parse_actor_and_marker_filters(&mut self) -> Result<ActorMarkerFilters, ExprError> {
        let mut author: Option<String> = None;
        let mut exclude_author: Vec<String> = Vec::new();
        let mut marker: Option<String> = None;

        loop {
            if self.consume_keyword("from") {
                let (actor, _) = self.expect_value("actor name")?;
                author = Some(actor);
            } else if self.consume_keyword("exclude") {
                exclude_author.extend(self.parse_value_list("actor name")?);
            } else if self.consume_keyword("marker") {
                let (tag, _) = self.expect_value("marker tag")?;
                marker = Some(tag);
            } else {
                break;
            }
        }

        let exclude_author = if exclude_author.is_empty() {
            None
        } else {
            Some(exclude_author)
        };
        Ok(ActorMarkerFilters {
            author,
            exclude_author,
            marker,
        })
    }
}

struct ActorMarkerFilters {
    author: Option<String>,
    exclude_author: Option<Vec<String>>,
    marker: Option<String>,
}

pub fn parse_expr(input: &str, default_pr: Option<u64>) -> Result<CompositeExpr, ExprError> {
    if let Some(pr) = default_pr
        && pr == 0
    {
        return Err(ExprError::new("default PR number must be positive", None));
    }
    let tokens = lex(input)?;
    if tokens.is_empty() {
        return Err(ExprError::new("empty expression", Some(0)));
    }
    let mut parser = Parser::new(tokens, default_pr);
    let expr = parser.parse_sequence()?;
    if let Some(extra) = parser.peek() {
        return Err(ExprError::new(
            format!("unexpected token '{}'", token_display(&extra.kind)),
            Some(extra.offset),
        ));
    }
    validate_composite_expr(&expr).map_err(|e| ExprError::new(e.to_string(), None))?;
    Ok(expr)
}

fn token_display(kind: &TokenKind) -> &str {
    match kind {
        TokenKind::LParen => "(",
        TokenKind::RParen => ")",
        TokenKind::Comma => ",",
        TokenKind::Word(w) | TokenKind::Str(w) => w.as_str(),
    }
}

pub fn compile_composite_target(
    input: &str,
    opts: CompileOptions,
) -> Result<CompositeTarget, ExprError> {
    let expr = parse_expr(input, opts.default_pr_number)?;
    let target = CompositeTarget {
        version: 1,
        expr,
        head_sha: opts.head_sha,
        follow_head: if opts.follow_head { Some(true) } else { None },
        default_pr_number: opts.default_pr_number,
        since_seq: opts.since_seq,
        label: opts.label,
    };
    validate_composite_target(&target).map_err(|e| ExprError::new(e.to_string(), None))?;
    Ok(target)
}

pub fn validate_composite_expr(expr: &CompositeExpr) -> Result<(), ProtoError> {
    let mut leaf_count = 0usize;
    let mut timer_count = 0usize;
    let mut distinct_prs = BTreeSet::new();
    let mut seen_ids = HashSet::new();

    validate_node(
        expr,
        1,
        false,
        &mut leaf_count,
        &mut timer_count,
        &mut distinct_prs,
        &mut seen_ids,
    )?;

    if leaf_count > COMPOSITE_MAX_LEAVES {
        return Err(ProtoError::InvalidFrame(format!(
            "composite expression has {leaf_count} leaves, exceeding limit {COMPOSITE_MAX_LEAVES}"
        )));
    }
    if distinct_prs.len() > COMPOSITE_MAX_TARGETS {
        return Err(ProtoError::InvalidFrame(format!(
            "composite expression references {} distinct pull requests, exceeding limit {COMPOSITE_MAX_TARGETS}",
            distinct_prs.len()
        )));
    }
    if timer_count > COMPOSITE_MAX_TIMERS {
        return Err(ProtoError::InvalidFrame(format!(
            "composite expression defines {timer_count} timers, exceeding limit {COMPOSITE_MAX_TIMERS}"
        )));
    }
    Ok(())
}

fn validate_bounded_string(value: &str, max_len: usize, field: &str) -> Result<(), ProtoError> {
    if value.is_empty() || value.len() > max_len {
        return Err(ProtoError::InvalidFrame(format!(
            "{field} must be 1..={max_len} characters"
        )));
    }
    Ok(())
}

fn validate_bounded_list(
    items: &[String],
    max_items: usize,
    max_len: usize,
    field: &str,
) -> Result<(), ProtoError> {
    if items.len() > max_items {
        return Err(ProtoError::InvalidFrame(format!(
            "{field} may contain at most {max_items} entries"
        )));
    }
    for item in items {
        validate_bounded_string(item, max_len, field)?;
    }
    Ok(())
}

fn validate_leaf_spec(spec: &CompositeLeafPredicate) -> Result<(), ProtoError> {
    match spec {
        CompositeLeafPredicate::CiGreen {
            except,
            await_check,
            ..
        } => {
            if let Some(list) = except {
                validate_bounded_list(list, 16, 256, "except")?;
            }
            if let Some(list) = await_check {
                validate_bounded_list(list, 16, 256, "awaitCheck")?;
            }
        }
        CompositeLeafPredicate::CiFailed { except }
        | CompositeLeafPredicate::CiComplete { except, .. } => {
            if let Some(list) = except {
                validate_bounded_list(list, 16, 256, "except")?;
            }
        }
        CompositeLeafPredicate::ReviewApproved {
            author,
            exclude_author,
            marker,
        }
        | CompositeLeafPredicate::ReviewChangesRequested {
            author,
            exclude_author,
            marker,
        }
        | CompositeLeafPredicate::ReviewSubmitted {
            author,
            exclude_author,
            marker,
            ..
        }
        | CompositeLeafPredicate::CommentNew {
            author,
            exclude_author,
            marker,
        } => {
            if let Some(a) = author {
                validate_bounded_string(a, 128, "author")?;
            }
            if let Some(list) = exclude_author {
                validate_bounded_list(list, 16, 128, "excludeAuthor")?;
            }
            if let Some(m) = marker {
                validate_bounded_string(m, 256, "marker")?;
            }
        }
        CompositeLeafPredicate::Quiet {
            seconds,
            exclude_author,
            ..
        } => {
            if !(MIN_QUIET_SECS..=MAX_QUIET_SECS).contains(seconds) {
                return Err(ProtoError::InvalidFrame(
                    "quiet seconds must be in 1..=86400".to_owned(),
                ));
            }
            if let Some(list) = exclude_author {
                validate_bounded_list(list, 16, 128, "excludeAuthor")?;
            }
        }
        CompositeLeafPredicate::LabelPresent { label }
        | CompositeLeafPredicate::LabelAbsent { label }
        | CompositeLeafPredicate::LabelAdded { label }
        | CompositeLeafPredicate::LabelRemoved { label } => {
            validate_bounded_string(label, 128, "label")?;
        }
        CompositeLeafPredicate::ThreadsResolved
        | CompositeLeafPredicate::ThreadsOpen
        | CompositeLeafPredicate::Draft
        | CompositeLeafPredicate::Mergeable
        | CompositeLeafPredicate::Merged
        | CompositeLeafPredicate::Closed
        | CompositeLeafPredicate::Queue => {}
    }
    Ok(())
}

fn validate_node(
    node: &CompositeExpr,
    depth: usize,
    inside_negate: bool,
    leaf_count: &mut usize,
    timer_count: &mut usize,
    distinct_prs: &mut BTreeSet<u64>,
    seen_ids: &mut HashSet<String>,
) -> Result<(), ProtoError> {
    if depth > COMPOSITE_MAX_DEPTH {
        return Err(ProtoError::InvalidFrame(format!(
            "composite expression depth {depth} exceeds limit {COMPOSITE_MAX_DEPTH}"
        )));
    }

    match node {
        CompositeExpr::Leaf {
            id,
            pr_number,
            head_sha,
            spec,
            ..
        } => {
            validate_bounded_string(id, 64, "composite leaf id")?;
            if *pr_number == 0 {
                return Err(ProtoError::InvalidFrame(
                    "composite leaf prNumber must be > 0".to_owned(),
                ));
            }
            if let Some(sha) = head_sha {
                validate_bounded_string(sha, 128, "composite leaf headSha")?;
            }
            if !seen_ids.insert(id.clone()) {
                return Err(ProtoError::InvalidFrame(format!(
                    "duplicate composite node id '{id}'"
                )));
            }
            validate_leaf_spec(spec)?;
            *leaf_count += 1;
            distinct_prs.insert(*pr_number);
            if matches!(spec, CompositeLeafPredicate::Quiet { .. }) {
                *timer_count += 1;
            }
            if inside_negate && spec.is_occurrence_only() {
                return Err(ProtoError::InvalidFrame(format!(
                    "negate cannot wrap occurrence-only predicate '{}'; use `quiet <stream> for <duration>` instead",
                    spec.predicate_name()
                )));
            }
        }
        CompositeExpr::AllOf { children } | CompositeExpr::Either { children } => {
            if children.len() < 2 || children.len() > COMPOSITE_MAX_LEAVES {
                return Err(ProtoError::InvalidFrame(format!(
                    "composite logical operator must have 2..={COMPOSITE_MAX_LEAVES} children"
                )));
            }
            for child in children {
                validate_node(
                    child,
                    depth + 1,
                    inside_negate,
                    leaf_count,
                    timer_count,
                    distinct_prs,
                    seen_ids,
                )?;
            }
        }
        CompositeExpr::Negate { child } => {
            validate_node(
                child,
                depth + 1,
                true,
                leaf_count,
                timer_count,
                distinct_prs,
                seen_ids,
            )?;
        }
        CompositeExpr::Sequence { stages } => {
            if inside_negate {
                return Err(ProtoError::InvalidFrame(
                    "negate cannot wrap temporal sequence operator".to_owned(),
                ));
            }
            if stages.len() < 2 || stages.len() > 8 {
                return Err(ProtoError::InvalidFrame(
                    "composite sequence operator must have 2..=8 stages".to_owned(),
                ));
            }
            for stage in stages {
                validate_node(
                    stage,
                    depth + 1,
                    inside_negate,
                    leaf_count,
                    timer_count,
                    distinct_prs,
                    seen_ids,
                )?;
            }
        }
        CompositeExpr::HoldFor {
            id,
            duration_ms,
            child,
        } => {
            if id.is_empty() || id.len() > 64 {
                return Err(ProtoError::InvalidFrame(
                    "composite holdFor id must be 1..=64 characters".to_owned(),
                ));
            }
            if !seen_ids.insert(id.clone()) {
                return Err(ProtoError::InvalidFrame(format!(
                    "duplicate composite node id '{id}'"
                )));
            }
            if inside_negate {
                return Err(ProtoError::InvalidFrame(
                    "negate cannot wrap temporal holdFor operator".to_owned(),
                ));
            }
            if !(COMPOSITE_MIN_DURATION_MS..=COMPOSITE_MAX_DURATION_MS).contains(duration_ms) {
                return Err(ProtoError::InvalidFrame(
                    "composite holdFor durationMs must be in 1000..=259200000".to_owned(),
                ));
            }
            *timer_count += 1;
            validate_node(
                child,
                depth + 1,
                inside_negate,
                leaf_count,
                timer_count,
                distinct_prs,
                seen_ids,
            )?;
        }
        CompositeExpr::Deadline {
            id,
            within_ms,
            child,
            ..
        } => {
            if id.is_empty() || id.len() > 64 {
                return Err(ProtoError::InvalidFrame(
                    "composite deadline id must be 1..=64 characters".to_owned(),
                ));
            }
            if !seen_ids.insert(id.clone()) {
                return Err(ProtoError::InvalidFrame(format!(
                    "duplicate composite node id '{id}'"
                )));
            }
            if inside_negate {
                return Err(ProtoError::InvalidFrame(
                    "negate cannot wrap temporal deadline operator".to_owned(),
                ));
            }
            if !(COMPOSITE_MIN_DURATION_MS..=COMPOSITE_MAX_DURATION_MS).contains(within_ms) {
                return Err(ProtoError::InvalidFrame(
                    "composite deadline withinMs must be in 1000..=259200000".to_owned(),
                ));
            }
            *timer_count += 1;
            validate_node(
                child,
                depth + 1,
                inside_negate,
                leaf_count,
                timer_count,
                distinct_prs,
                seen_ids,
            )?;
        }
    }
    Ok(())
}

pub fn validate_composite_target(target: &CompositeTarget) -> Result<(), ProtoError> {
    if target.version != 1 {
        return Err(ProtoError::InvalidFrame(format!(
            "unsupported composite version {} (expected 1)",
            target.version
        )));
    }
    if target.default_pr_number == Some(0) {
        return Err(ProtoError::InvalidFrame(
            "composite defaultPrNumber must be > 0".to_owned(),
        ));
    }
    if let Some(sha) = &target.head_sha {
        validate_bounded_string(sha, 128, "composite headSha")?;
    }
    if let Some(label) = &target.label {
        validate_bounded_string(label, 256, "composite label")?;
    }
    validate_composite_expr(&target.expr)
}

fn format_duration_ms(ms: u64) -> String {
    let mut secs = ms / 1_000;
    if secs == 0 {
        return "0s".to_owned();
    }
    let mut out = String::new();
    let hours = secs / 3_600;
    secs %= 3_600;
    let mins = secs / 60;
    secs %= 60;
    if hours > 0 {
        out.push_str(&format!("{hours}h"));
    }
    if mins > 0 {
        out.push_str(&format!("{mins}m"));
    }
    if secs > 0 {
        out.push_str(&format!("{secs}s"));
    }
    out
}

fn quote_if_needed(value: &str) -> String {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | ',' | '"' | '\'' | '*' | '?'))
    {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        value.to_owned()
    }
}

fn format_leaf(pr_number: u64, spec: &CompositeLeafPredicate) -> String {
    let mut parts = vec![format!("pr {pr_number}")];
    match spec {
        CompositeLeafPredicate::CiGreen {
            except,
            await_check,
            fail_fast,
            ..
        } => {
            parts.push("ci green".to_owned());
            if let Some(list) = except {
                for pat in list {
                    parts.push(format!("except {}", quote_if_needed(pat)));
                }
            }
            if let Some(list) = await_check {
                for pat in list {
                    parts.push(format!("await-check {}", quote_if_needed(pat)));
                }
            }
            if *fail_fast == Some(true) {
                parts.push("fail-fast".to_owned());
            }
        }
        CompositeLeafPredicate::CiFailed { except } => {
            parts.push("ci failed".to_owned());
            if let Some(list) = except {
                for pat in list {
                    parts.push(format!("except {}", quote_if_needed(pat)));
                }
            }
        }
        CompositeLeafPredicate::CiComplete { except, .. } => {
            parts.push("ci complete".to_owned());
            if let Some(list) = except {
                for pat in list {
                    parts.push(format!("except {}", quote_if_needed(pat)));
                }
            }
        }
        CompositeLeafPredicate::ThreadsResolved => parts.push("threads resolved".to_owned()),
        CompositeLeafPredicate::ThreadsOpen => parts.push("threads open".to_owned()),
        CompositeLeafPredicate::ReviewApproved {
            author,
            exclude_author,
            marker,
        } => {
            parts.push("review approved".to_owned());
            append_actor_marker(&mut parts, author, exclude_author, marker);
        }
        CompositeLeafPredicate::ReviewChangesRequested {
            author,
            exclude_author,
            marker,
        } => {
            parts.push("review changes-requested".to_owned());
            append_actor_marker(&mut parts, author, exclude_author, marker);
        }
        CompositeLeafPredicate::ReviewSubmitted {
            author,
            exclude_author,
            marker,
            ..
        } => {
            parts.push("review new".to_owned());
            append_actor_marker(&mut parts, author, exclude_author, marker);
        }
        CompositeLeafPredicate::CommentNew {
            author,
            exclude_author,
            marker,
        } => {
            parts.push("comment new".to_owned());
            append_actor_marker(&mut parts, author, exclude_author, marker);
        }
        CompositeLeafPredicate::Quiet {
            stream,
            seconds,
            exclude_author,
        } => {
            parts.push(format!(
                "quiet {} for {}",
                stream.as_str(),
                format_duration_ms(seconds.saturating_mul(1_000))
            ));
            if let Some(list) = exclude_author {
                for actor in list {
                    parts.push(format!("exclude {}", quote_if_needed(actor)));
                }
            }
        }
        CompositeLeafPredicate::LabelPresent { label } => {
            parts.push(format!("label present {}", quote_if_needed(label)));
        }
        CompositeLeafPredicate::LabelAbsent { label } => {
            parts.push(format!("label absent {}", quote_if_needed(label)));
        }
        CompositeLeafPredicate::LabelAdded { label } => {
            parts.push(format!("label added {}", quote_if_needed(label)));
        }
        CompositeLeafPredicate::LabelRemoved { label } => {
            parts.push(format!("label removed {}", quote_if_needed(label)));
        }
        CompositeLeafPredicate::Draft => parts.push("draft".to_owned()),
        CompositeLeafPredicate::Mergeable => parts.push("mergeable".to_owned()),
        CompositeLeafPredicate::Merged => parts.push("merged".to_owned()),
        CompositeLeafPredicate::Closed => parts.push("closed".to_owned()),
        CompositeLeafPredicate::Queue => parts.push("queue".to_owned()),
    }
    parts.join(" ")
}

fn append_actor_marker(
    parts: &mut Vec<String>,
    author: &Option<String>,
    exclude_author: &Option<Vec<String>>,
    marker: &Option<String>,
) {
    if let Some(a) = author {
        parts.push(format!("from {}", quote_if_needed(a)));
    }
    if let Some(list) = exclude_author {
        for actor in list {
            parts.push(format!("exclude {}", quote_if_needed(actor)));
        }
    }
    if let Some(m) = marker {
        parts.push(format!("marker {}", quote_if_needed(m)));
    }
}

fn precedence(expr: &CompositeExpr) -> u8 {
    match expr {
        CompositeExpr::Sequence { .. } => 1,
        CompositeExpr::Deadline { .. } => 2,
        CompositeExpr::Either { .. } => 3,
        CompositeExpr::AllOf { .. } => 4,
        CompositeExpr::Negate { .. } => 5,
        CompositeExpr::HoldFor { .. } => 6,
        CompositeExpr::Leaf { .. } => 7,
    }
}

fn format_with_prec(expr: &CompositeExpr, parent_prec: u8) -> String {
    let my_prec = precedence(expr);
    let inner = match expr {
        CompositeExpr::Leaf {
            pr_number, spec, ..
        } => format_leaf(*pr_number, spec),
        CompositeExpr::AllOf { children } => children
            .iter()
            .map(|c| format_with_prec(c, my_prec))
            .collect::<Vec<_>>()
            .join(" and "),
        CompositeExpr::Either { children } => children
            .iter()
            .map(|c| format_with_prec(c, my_prec))
            .collect::<Vec<_>>()
            .join(" or "),
        CompositeExpr::Negate { child } => {
            format!("not {}", format_with_prec(child, my_prec))
        }
        CompositeExpr::Sequence { stages } => stages
            .iter()
            .map(|s| format_with_prec(s, my_prec))
            .collect::<Vec<_>>()
            .join(" then "),
        CompositeExpr::HoldFor {
            duration_ms, child, ..
        } => format!(
            "{} for {}",
            format_with_prec(child, my_prec + 1),
            format_duration_ms(*duration_ms)
        ),
        CompositeExpr::Deadline {
            within_ms,
            otherwise,
            child,
            ..
        } => format!(
            "{} within {} otherwise {}",
            format_with_prec(child, my_prec + 1),
            format_duration_ms(*within_ms),
            otherwise.as_str()
        ),
    };
    if my_prec < parent_prec {
        format!("({inner})")
    } else {
        inner
    }
}

#[must_use]
pub fn format_expr(expr: &CompositeExpr) -> String {
    format_with_prec(expr, 0)
}

fn collect_prs(expr: &CompositeExpr, out: &mut BTreeSet<u64>) {
    match expr {
        CompositeExpr::Leaf { pr_number, .. } => {
            out.insert(*pr_number);
        }
        CompositeExpr::AllOf { children } | CompositeExpr::Either { children } => {
            for c in children {
                collect_prs(c, out);
            }
        }
        CompositeExpr::Sequence { stages } => {
            for s in stages {
                collect_prs(s, out);
            }
        }
        CompositeExpr::Negate { child }
        | CompositeExpr::HoldFor { child, .. }
        | CompositeExpr::Deadline { child, .. } => collect_prs(child, out),
    }
}

fn analyze_walk(
    expr: &CompositeExpr,
    depth: usize,
    max_depth: &mut usize,
    leaf_ids: &mut Vec<String>,
    timers: &mut Vec<TimerSummary>,
    prs: &mut BTreeSet<u64>,
) {
    if depth > *max_depth {
        *max_depth = depth;
    }
    match expr {
        CompositeExpr::Leaf {
            id,
            pr_number,
            spec,
            ..
        } => {
            leaf_ids.push(id.clone());
            prs.insert(*pr_number);
            if let CompositeLeafPredicate::Quiet { seconds, .. } = spec {
                timers.push(TimerSummary {
                    id: id.clone(),
                    kind: "quiet".to_owned(),
                    duration_ms: seconds.saturating_mul(1_000),
                });
            }
        }
        CompositeExpr::AllOf { children } | CompositeExpr::Either { children } => {
            for c in children {
                analyze_walk(c, depth + 1, max_depth, leaf_ids, timers, prs);
            }
        }
        CompositeExpr::Sequence { stages } => {
            for s in stages {
                analyze_walk(s, depth + 1, max_depth, leaf_ids, timers, prs);
            }
        }
        CompositeExpr::Negate { child } => {
            analyze_walk(child, depth + 1, max_depth, leaf_ids, timers, prs);
        }
        CompositeExpr::HoldFor {
            id,
            duration_ms,
            child,
        } => {
            timers.push(TimerSummary {
                id: id.clone(),
                kind: "holdFor".to_owned(),
                duration_ms: *duration_ms,
            });
            analyze_walk(child, depth + 1, max_depth, leaf_ids, timers, prs);
        }
        CompositeExpr::Deadline {
            id,
            within_ms,
            child,
            ..
        } => {
            timers.push(TimerSummary {
                id: id.clone(),
                kind: "deadline".to_owned(),
                duration_ms: *within_ms,
            });
            analyze_walk(child, depth + 1, max_depth, leaf_ids, timers, prs);
        }
    }
}

#[must_use]
pub fn analyze_expr(expr: &CompositeExpr) -> ExprAnalysis {
    let mut max_depth = 0usize;
    let mut leaf_ids = Vec::new();
    let mut timers = Vec::new();
    let mut prs = BTreeSet::new();
    analyze_walk(
        expr,
        1,
        &mut max_depth,
        &mut leaf_ids,
        &mut timers,
        &mut prs,
    );
    let referenced_prs: Vec<u64> = prs.into_iter().collect();
    let leaf_count = leaf_ids.len();
    let distinct_targets = referenced_prs.len();
    ExprAnalysis {
        canonical: format_expr(expr),
        referenced_prs,
        leaf_ids,
        timers,
        depth: max_depth,
        leaf_count,
        distinct_targets,
        estimated_snapshot_reads: distinct_targets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_matches_spec() {
        let expr = parse_expr(
            "not draft and ci green or ci failed within 30m otherwise wake then comment new",
            Some(42),
        )
        .expect("should parse");
        match &expr {
            CompositeExpr::Sequence { stages } => {
                assert_eq!(stages.len(), 2);
                assert!(matches!(
                    &stages[0],
                    CompositeExpr::Deadline {
                        otherwise: DeadlineOtherwise::Wake,
                        within_ms: 1_800_000,
                        child,
                        ..
                    } if matches!(child.as_ref(), CompositeExpr::Either { children } if children.len() == 2)
                ));
                assert!(matches!(
                    &stages[1],
                    CompositeExpr::Leaf {
                        spec: CompositeLeafPredicate::CommentNew { .. },
                        ..
                    }
                ));
            }
            other => panic!("expected sequence, got {other:?}"),
        }
        let roundtrip = parse_expr(&format_expr(&expr), None).expect("roundtrip should parse");
        assert_eq!(format_expr(&roundtrip), format_expr(&expr));
    }

    #[test]
    fn parses_quoted_globs_and_multi_pr() {
        let expr = parse_expr(
            r#"pr 10 ci green except "Gate: *", "Flake ?" fail-fast and pr 11 mergeable"#,
            None,
        )
        .expect("should parse");
        let analysis = analyze_expr(&expr);
        assert_eq!(analysis.referenced_prs, vec![10, 11]);
        assert_eq!(analysis.leaf_count, 2);
        assert_eq!(analysis.distinct_targets, 2);
        let json = serde_json::to_value(&expr).expect("serialize");
        assert_eq!(json["op"], "allOf");
        assert_eq!(json["children"][0]["spec"]["predicate"], "ci_green");
        assert_eq!(json["children"][0]["spec"]["failFast"], true);
        assert_eq!(json["children"][0]["spec"]["except"][0], "Gate: *");
        assert_eq!(json["children"][0]["spec"]["except"][1], "Flake ?");
    }

    #[test]
    fn rejects_negate_over_occurrence_and_temporal() {
        let err = parse_expr("not comment new", Some(42)).expect_err("should reject");
        assert!(err.message.contains("quiet"));
        let err = parse_expr("not (review new)", Some(42)).expect_err("should reject");
        assert!(err.message.contains("quiet"));
        let err = parse_expr("not (quiet review for 2m)", Some(42)).expect_err("should reject");
        assert!(err.message.contains("quiet"));
        let err = parse_expr("not (ci green then merged)", Some(42)).expect_err("should reject");
        assert!(err.message.contains("sequence"));
        let err = parse_expr("not (ci green for 2m)", Some(42)).expect_err("should reject");
        assert!(err.message.contains("holdFor"));
    }

    #[test]
    fn enforces_bounds_and_duplicate_ids() {
        // Depth > 8
        let nested = "((((((((ci green))))))))";
        let _ = parse_expr(nested, Some(1)).expect("parens do not add AST depth");

        let mut expr = CompositeExpr::Leaf {
            id: "l1".to_owned(),
            pr_number: 1,
            head_sha: None,
            follow_head: None,
            spec: CompositeLeafPredicate::Draft,
        };
        for _ in 0..8 {
            expr = CompositeExpr::Negate {
                child: Box::new(expr),
            };
        }
        assert!(validate_composite_expr(&expr).is_err());

        // Duplicate IDs
        let dup = CompositeExpr::AllOf {
            children: vec![
                CompositeExpr::Leaf {
                    id: "dup".to_owned(),
                    pr_number: 1,
                    head_sha: None,
                    follow_head: None,
                    spec: CompositeLeafPredicate::Draft,
                },
                CompositeExpr::Leaf {
                    id: "dup".to_owned(),
                    pr_number: 2,
                    head_sha: None,
                    follow_head: None,
                    spec: CompositeLeafPredicate::Merged,
                },
            ],
        };
        let err = validate_composite_expr(&dup).expect_err("duplicate id must fail");
        assert!(err.to_string().contains("duplicate"));

        // > 16 leaves
        let leaves: Vec<CompositeExpr> = (1..=17)
            .map(|n| CompositeExpr::Leaf {
                id: format!("l{n}"),
                pr_number: n,
                head_sha: None,
                follow_head: None,
                spec: CompositeLeafPredicate::Merged,
            })
            .collect();
        let too_many = CompositeExpr::AllOf { children: leaves };
        assert!(validate_composite_expr(&too_many).is_err());

        // > 8 timers
        let timed: Vec<CompositeExpr> = (1..=9)
            .map(|n| CompositeExpr::HoldFor {
                id: format!("h{n}"),
                duration_ms: 1_000,
                child: Box::new(CompositeExpr::Leaf {
                    id: format!("l{n}"),
                    pr_number: n,
                    head_sha: None,
                    follow_head: None,
                    spec: CompositeLeafPredicate::Draft,
                }),
            })
            .collect();
        let too_many_timers = CompositeExpr::AllOf { children: timed };
        assert!(validate_composite_expr(&too_many_timers).is_err());
    }

    #[test]
    fn quiet_leaf_consumes_for_without_wrapping_hold_for() {
        let expr = parse_expr("quiet review for 2m exclude bot-a", Some(7)).expect("parse");
        match expr {
            CompositeExpr::Leaf { spec, .. } => {
                assert_eq!(
                    spec,
                    CompositeLeafPredicate::Quiet {
                        stream: QuietStream::Review,
                        seconds: 120,
                        exclude_author: Some(vec!["bot-a".to_owned()]),
                    }
                );
            }
            other => panic!("expected quiet leaf, got {other:?}"),
        }
    }

    #[test]
    fn hold_for_wraps_non_quiet_primary() {
        let expr = parse_expr("ci green for 2m", Some(7)).expect("parse");
        assert!(matches!(
            expr,
            CompositeExpr::HoldFor {
                duration_ms: 120_000,
                ..
            }
        ));
    }

    #[test]
    fn all_leaf_predicates_roundtrip_and_format() {
        let inputs = [
            "pr 1 ci green",
            "pr 1 ci failed except lint",
            "pr 1 ci complete",
            "pr 1 threads resolved",
            "pr 1 threads open",
            "pr 1 review approved from alice exclude bob marker v1",
            "pr 1 review changes-requested",
            "pr 1 review new from alice",
            "pr 1 comment new marker ping",
            "pr 1 quiet all for 30s",
            "pr 1 label present ready",
            "pr 1 label absent wip",
            "pr 1 label added approved",
            "pr 1 label removed blocked",
            "pr 1 draft",
            "pr 1 mergeable",
            "pr 1 merged",
            "pr 1 closed",
            "pr 1 queue",
        ];
        for raw in inputs {
            let expr = parse_expr(raw, None).unwrap_or_else(|e| panic!("failed '{raw}': {e}"));
            let formatted = format_expr(&expr);
            let reparsed = parse_expr(&formatted, None)
                .unwrap_or_else(|e| panic!("reparse failed '{formatted}': {e}"));
            assert_eq!(format_expr(&reparsed), formatted);
        }
    }

    #[test]
    fn rejects_oversized_fields_and_lists_and_empty_head_sha() {
        let seventeen_globs: Vec<String> = (0..17).map(|i| format!("chk-{i}")).collect();
        let bad_except = CompositeExpr::Leaf {
            id: "l1".to_owned(),
            pr_number: 1,
            head_sha: None,
            follow_head: None,
            spec: CompositeLeafPredicate::CiGreen {
                except: Some(seventeen_globs),
                await_check: None,
                fail_fast: None,
                startup_grace_ms: None,
                cancel_grace_ms: None,
            },
        };
        assert!(validate_composite_expr(&bad_except).is_err());

        let empty_sha = CompositeTarget {
            version: 1,
            expr: CompositeExpr::Leaf {
                id: "l1".to_owned(),
                pr_number: 1,
                head_sha: Some(String::new()),
                follow_head: None,
                spec: CompositeLeafPredicate::Draft,
            },
            head_sha: None,
            follow_head: None,
            default_pr_number: None,
            since_seq: None,
            label: None,
        };
        assert!(validate_composite_target(&empty_sha).is_err());

        let oversized_label = CompositeTarget {
            version: 1,
            expr: CompositeExpr::Leaf {
                id: "l1".to_owned(),
                pr_number: 1,
                head_sha: None,
                follow_head: None,
                spec: CompositeLeafPredicate::LabelPresent {
                    label: "x".repeat(129),
                },
            },
            head_sha: None,
            follow_head: None,
            default_pr_number: None,
            since_seq: None,
            label: None,
        };
        assert!(validate_composite_target(&oversized_label).is_err());

        let oversized_target_label = CompositeTarget {
            version: 1,
            expr: CompositeExpr::Leaf {
                id: "l1".to_owned(),
                pr_number: 1,
                head_sha: None,
                follow_head: None,
                spec: CompositeLeafPredicate::Draft,
            },
            head_sha: None,
            follow_head: None,
            default_pr_number: None,
            since_seq: None,
            label: Some("t".repeat(257)),
        };
        assert!(validate_composite_target(&oversized_target_label).is_err());
    }
}
