//! slimdock CLI binary.
//!
//! Renders analysis reports in human or JSON format.
//! Exit codes: 0=ok, 1=runtime error, 2=check failed.

mod commands;
mod render;

use clap::{Parser, Subcommand};

/// Docker Image Layer Analyzer & Optimizer.
///
/// Analyzes Docker/OCI images to find wasted space, leaked secrets,
/// and Dockerfile inefficiencies. CI-friendly with JSON output and meaningful exit codes.
#[derive(Parser)]
#[command(
    name = "slimdock",
    version,
    about = "Docker Image Layer Analyzer & Optimizer",
    long_about = None,
    after_help = "Exit codes:\n  0  Ok / all checks passed\n  1  Runtime error (bad image, IO failure)\n  2  Check failed (size exceeded, secrets found) — CI failure signal"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Output format.
    #[arg(long, global = true, default_value = "human")]
    format: OutputFormat,

    /// Suppress non-essential output.
    #[arg(long, global = true)]
    quiet: bool,

    /// Disable colored output (auto-detected for non-TTY).
    #[arg(long, global = true)]
    no_color: bool,
}

#[derive(Debug, Clone, clap::ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
}

#[derive(Subcommand)]
enum Commands {
    /// Layer-by-layer analysis with size table.
    Analyze {
        /// Docker image name or path to tarball.
        image: String,
    },
    /// Wasted-space report grouped by cause.
    Waste {
        /// Docker image name or path to tarball.
        image: String,
    },
    /// Secret/sensitive-file detection.
    Secrets {
        /// Docker image name or path to tarball.
        image: String,
    },
    /// Dockerfile heuristic suggestions.
    Suggest {
        /// Path to Dockerfile.
        dockerfile: String,
    },
    /// CI check: compose waste + secrets + size checks.
    Check {
        /// Docker image name or path to tarball.
        image: String,

        /// Max image size (e.g. "300MB").
        #[arg(long)]
        max_size: Option<String>,

        /// Fail if secrets are found.
        #[arg(long)]
        fail_on_secrets: bool,

        /// Max allowed waste (bytes or percentage, e.g. "50MB" or "10%").
        #[arg(long)]
        max_waste: Option<String>,

        /// Path to Dockerfile for suggest checks.
        #[arg(long)]
        dockerfile: Option<String>,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let use_color = !cli.no_color && atty_is_tty();

    let result = match cli.command {
        Commands::Analyze { image } => commands::analyze(&image, &cli.format, cli.quiet, use_color),
        Commands::Waste { image } => commands::waste(&image, &cli.format, cli.quiet, use_color),
        Commands::Secrets { image } => commands::secrets(&image, &cli.format, cli.quiet, use_color),
        Commands::Suggest { dockerfile } => {
            commands::suggest(&dockerfile, &cli.format, cli.quiet, use_color)
        }
        Commands::Check {
            image,
            max_size,
            fail_on_secrets,
            max_waste,
            dockerfile,
        } => commands::check(
            &image,
            max_size.as_deref(),
            fail_on_secrets,
            max_waste.as_deref(),
            dockerfile.as_deref(),
            &cli.format,
            cli.quiet,
            use_color,
        ),
    };

    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("Error: {:#}", e);
            std::process::exit(1)
        }
    }
}

/// Detect if stdout is a TTY.
fn atty_is_tty() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::isatty(libc::STDOUT_FILENO) != 0 }
    }
    #[cfg(not(unix))]
    {
        // On Windows, assume TTY unless NO_COLOR is set
        std::env::var("NO_COLOR").is_err()
    }
}
