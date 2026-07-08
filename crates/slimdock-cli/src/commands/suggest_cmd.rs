//! `slimdock suggest` command.

use anyhow::Result;
use std::path::Path;

use slimdock_core::analysis::suggest::analyze_dockerfile;
use slimdock_core::dockerfile::parse_dockerfile_from_path;

use crate::render::{human, json};
use crate::OutputFormat;

/// Run the `suggest` command.
pub fn suggest(
    dockerfile_path: &str,
    format: &OutputFormat,
    quiet: bool,
    use_color: bool,
) -> Result<i32> {
    let path = Path::new(dockerfile_path);
    if !path.exists() {
        anyhow::bail!("Dockerfile not found: {}", dockerfile_path);
    }

    let df = parse_dockerfile_from_path(path)?;
    if !quiet {
        eprintln!(
            "Analyzing {} ({} instructions)...",
            dockerfile_path,
            df.instructions.len()
        );
    }

    let report = analyze_dockerfile(&df);

    match format {
        OutputFormat::Json => json::print_json(&report)?,
        OutputFormat::Human => human::print_suggest(&report, use_color)?,
    }

    Ok(0)
}
