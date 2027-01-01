pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../../skills/wfg/SKILL.md");

pub struct DocTopic {
    pub slug: &'static str,
    pub title: &'static str,
    pub url: &'static str,
    pub content: &'static str,
}

pub const DOC_TOPICS: &[DocTopic] = &[
    DocTopic {
        slug: "overview",
        title: "Overview and core concepts",
        url: "https://waitforgit.dev/docs/",
        content: include_str!("../../../docs/overview.md"),
    },
    DocTopic {
        slug: "pr",
        title: "Pull request waits (wfg pr)",
        url: "https://waitforgit.dev/docs/cli/#pr",
        content: include_str!("../../../docs/pr.md"),
    },
    DocTopic {
        slug: "run",
        title: "Runs, statuses, issues, releases, deploys, and events",
        url: "https://waitforgit.dev/docs/cli/#run",
        content: include_str!("../../../docs/run.md"),
    },
    DocTopic {
        slug: "watch",
        title: "Continuous Watch and Digest Windows (wfg watch)",
        url: "https://waitforgit.dev/docs/continuous-watch/",
        content: include_str!("../../../docs/watch.md"),
    },
    DocTopic {
        slug: "self-hosting",
        title: "Self-hosting (Official App Relay & Sovereign App)",
        url: "https://waitforgit.dev/docs/self-hosting/",
        content: include_str!("../../../docs/self-hosting.md"),
    },
    DocTopic {
        slug: "security",
        title: "Security model and scro vault integration",
        url: "https://waitforgit.dev/docs/security/",
        content: include_str!("../../../docs/security.md"),
    },
    DocTopic {
        slug: "exit-codes",
        title: "Exit codes and JSON verdict schema",
        url: "https://waitforgit.dev/docs/cli/#exit-codes",
        content: include_str!("../../../docs/exit-codes.md"),
    },
    DocTopic {
        slug: "detached",
        title: "Detached waits, pull inbox, and wakeup destinations",
        url: "https://waitforgit.dev/docs/cli/#detached-waits",
        content: include_str!("../../../docs/detached.md"),
    },
];

#[must_use]
pub fn find_topic(slug: &str) -> Option<&'static DocTopic> {
    let normalized = slug.trim().to_ascii_lowercase();
    let canonical = match normalized.as_str() {
        "setup" => "overview",
        "cli" => "pr",
        "continuous-watch" => "watch",
        "inbox" | "waits" | "destinations" => "detached",
        other => other,
    };
    DOC_TOPICS.iter().find(|t| t.slug == canonical)
}

#[must_use]
pub fn format_topic_index() -> String {
    let mut out = String::from("Available offline topics (wfg docs <topic>):\n");
    for topic in DOC_TOPICS {
        out.push_str(&format!(
            "  {:<14} {} ({})\n",
            topic.slug, topic.title, topic.url
        ));
    }
    out
}
