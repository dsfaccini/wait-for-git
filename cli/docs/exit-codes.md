# Exit Codes and Verdicts

Every `wfg` invocation exits with a semantic status code from `0` to `6`.

Canonical online documentation: https://waitforgit.dev/docs/cli/#exit-codes

## Exit Code Table

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | `MATCH` | Target condition satisfied or non-empty digest batch ready. |
| `1` | `NEGATIVE_VERDICT` | Terminal negative verdict (`CI_FAILED`, `CHANGES_REQUESTED`, `EJECTED`, `CLOSED_UNMERGED`). |
| `2` | `USAGE_ERROR` | Invalid flags, duration, repo slug, cursor, quiet hours, or unknown docs topic. |
| `3` | `BLOCKED` | Action required before progress (`CONFLICTING`, `THREADS_OPEN`, `PENDING_DEPLOYMENT`, `BLOCKED`, `detached_wait_quota_exceeded`, `lease_generation_mismatch`, `lease_expired`). |
| `4` | `TIMEOUT` | `--timeout` reached before a terminal verdict arrived, or empty `wfg inbox claim`. |
| `5` | `SUPERSEDED` | Pinned `--head` commit SHA (`headSha`) was replaced by a newer push. |
| `6` | `UNAVAILABLE` | Missing/rejected authentication, unreachable Gateway, or uncertain local action outcome (`ACTION_OUTCOME_UNCERTAIN`). |

## Verdict Strings (`--json`)

One-Shot Wait JSON output matches the `VerdictOutput` wire schema (`camelCase` fields, `SCREAMING_SNAKE_CASE` verdict):

- Exit `0`: `READY`, `GREEN`, `COMPLETE`, `QUIET`, `MERGED`, `REVIEWED`, `COMMENTED`, `LABEL_MATCHED`, `DEPLOYED`, `EVENT_MATCHED`, `BATCH_READY`
- Exit `1`: `CI_FAILED`, `CHANGES_REQUESTED`, `EJECTED`, `CLOSED_UNMERGED`
- Exit `2`: `USAGE_ERROR`
- Exit `3`: `CONFLICTING`, `THREADS_OPEN`, `PENDING_DEPLOYMENT`, `BLOCKED` (for example `REPO_COMMANDS_UNTRUSTED`)
- Exit `4`: `TIMEOUT`
- Exit `5`: `SUPERSEDED`
- Exit `6`: `UNAVAILABLE` (including `ACTION_OUTCOME_UNCERTAIN` and `PRE_ACTION_CURSOR_UNAVAILABLE`)

## One-Shot Wait JSON Fields (`VerdictOutput`)

- `verdict` — terminal verdict string above
- `exitCode` — integer `0..6`
- `repo` — `owner/name` repository slug
- `target` — canonical target label (e.g., `pr#42`, `run#12345`)
- `headSha` — optional commit SHA
- `cursor` — optional Sequence Cursor (`seq_<n>`)
- `failingChecks` — array of failing check/status names
- `pendingChecks` — array of pending check/status names
- `unresolvedThreads` — optional unresolved thread count
- `reason` — optional concise explanation
- `url` — optional GitHub URL
- `nextHint` — optional follow-up command hint
- `failureHints` — optional array of attempt-aware failure hint objects (`name`, `kind`, `conclusion`, optional `runId`, `runAttempt`, `checkRunId`, `appSlug`, `url`, `logCommand`)
- `decidedBy` — optional array of deciding composite clause IDs (e.g., `["pr42_comment_new"]`)
- `clauses` — optional array of per-clause evaluation results (`id`, optional `prNumber`, `predicate`, `value`, optional `reason`, `dueAtMs`, `seq`)
- `actionReceipts` — optional array of local action receipts (`stageIndex`, optional `prNumber`, `kind`, optional `arg`, `headSha`, `intentKey`, `status`, optional `preActionCursor`, optional `detail`)

## Continuous Watch JSON Fields (`DigestBatch`)

`wfg watch --json` emits `DigestBatch` objects instead of `VerdictOutput`:

- `repo`, `windowStartCursor`, `windowEndCursor`, `latestHeadSha`, `supersededShas`, `urgent`, `urgentTriggers`, `morningDigest`, `droppedCount`, `checksSummary`, `commentSummaries`, `events`
