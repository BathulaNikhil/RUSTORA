//! RUSTORA operator CLI (`rustora`).

use std::fs;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use rustora_core::{PlatformInfo, ServiceConfig};

#[derive(Debug, Parser)]
#[command(
    name = "rustora",
    version,
    about = "RUSTORA enterprise container orchestration CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print platform version, API contract version, and compatibility status as JSON.
    Version,
    /// Validate a RUSTORA JSON service configuration file against core schema invariants.
    ValidateConfig {
        /// Path to a JSON `ServiceConfig` file.
        #[arg(short, long)]
        file: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Version => {
            let info = PlatformInfo::current();
            let output =
                serde_json::to_string_pretty(&info).context("failed to serialize platform info")?;
            println!("{output}");
        }
        Commands::ValidateConfig { file } => {
            let raw = fs::read_to_string(&file)
                .with_context(|| format!("failed to read config file '{}'", file.display()))?;
            let config: ServiceConfig = serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse JSON config '{}'", file.display()))?;
            config
                .validate()
                .context("configuration failed validation")?;
            println!("Configuration '{}' is valid.", file.display());
        }
    }

    Ok(())
}
