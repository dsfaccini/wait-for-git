use std::process::ExitCode as ProcessExitCode;

use clap::{Parser, Subcommand};
use wfg_proto::ExitCode;

pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../../skills/wfg/SKILL.md");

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
    /// Print the embedded agent skill Markdown offline.
    Skill,
    /// Print offline documentation and canonical waitforgit.dev links.
    Docs {
        /// Optional topic name.
        topic: Option<String>,
    },
}

fn main() -> ProcessExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Skill => {
            print!("{EMBEDDED_SKILL_MD}");
            ProcessExitCode::from(ExitCode::Match.as_u8())
        }
        Command::Docs { topic } => {
            let suffix = topic.as_deref().unwrap_or("");
            println!("Offline docs ({suffix}): https://waitforgit.dev/docs/{suffix}");
            ProcessExitCode::from(ExitCode::Match.as_u8())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_non_empty_skill_document() {
        assert!(EMBEDDED_SKILL_MD.contains("name: wfg"));
    }
}
