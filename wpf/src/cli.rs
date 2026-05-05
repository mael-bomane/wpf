//! Command-line interface.
//!
//! The default entrypoint (`wpf` with no subcommand, or `wpf monitor`)
//! launches the TUI. Other subcommands are small admin tools operating on
//! the same SQLite store.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "wpf",
    about = "Watchful Packet Firewall — eBPF connection monitor & blocker",
    version,
    max_term_width = 100
)]
pub struct Cli {
    /// Path to a config.toml file.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Override the SQLite database path.
    #[arg(long, value_name = "PATH")]
    pub db: Option<PathBuf>,

    /// Increase logging verbosity (-v, -vv).
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Launch the TUI (default).
    Monitor,
    /// Manage rules.
    Rules {
        #[command(subcommand)]
        action: RuleAction,
    },
    /// Export session history.
    Export {
        /// Output path; `-` for stdout.
        #[arg(long, default_value = "-")]
        out: String,
        /// Format.
        #[arg(long, default_value = "jsonl")]
        format: ExportFormat,
    },
}

#[derive(Debug, Subcommand)]
pub enum RuleAction {
    /// List all rules.
    List,
    /// Add a block rule. Target is one of: ip=1.2.3.4, ip_port=1.2.3.4:443,
    /// domain=example.com, proc=firefox, pid=4321.
    Add {
        target: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        session: bool,
    },
    /// Remove a rule by id.
    Remove { id: i64 },
    /// Import rules from a JSON file.
    Import { path: PathBuf },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum ExportFormat {
    Jsonl,
    Csv,
}
