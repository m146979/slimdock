//! `slimdock check` command — CI gate.

use anyhow::Result;
use rayon::prelude::*;
use std::env;

use slimdock_core::analysis::secrets::detect_secrets;
use slimdock_core::analysis::waste::detect_waste;
use slimdock_core::fs_tree::FsTree;
use slimdock_core::image;
use slimdock_core::report::{parse_size, CheckReport, CheckResult};

use crate::render::{human, json};
use crate::OutputFormat;

/// Run the `check` command.
pub fn check(
    image_ref: &str,
    max_size: Option<&str>,
    fail_on_secrets: bool,
    max_waste: Option<&str>,
    _dockerfile_path: Option<&str>,
    format: &OutputFormat,
    _quiet: bool,
    use_color: bool,
) -> Result<i32> {
    let source = image::ImageSource::detect(image_ref)?;
    let img = image::load_from_source(source.clone())?;

    let digests: Vec<String> = img.layers.iter().map(|l| l.digest.clone()).collect();

    // Parallel layer indexing
    let mut indexed: Vec<(usize, _)> = img
        .layers
        .par_iter()
        .map(|layer| {
            let entries = source.stream_layer(layer.index, &digests)?;
            Ok((layer.index, entries))
        })
        .collect::<Result<Vec<_>>>()?;
    indexed.sort_by_key(|(idx, _)| *idx);

    // Sequential replay
    let mut tree = FsTree::default();
    for (idx, entries) in indexed {
        tree.apply_layer(idx, &entries);
    }

    let waste = detect_waste(&tree, &img.layers);
    let secrets = detect_secrets(&tree);
    let is_github = env::var("GITHUB_ACTIONS").is_ok();

    // Size check
    let size_check = if let Some(limit_str) = max_size {
        let limit = parse_size(limit_str)?;
        let passed = img.summary.total_size <= limit;
        let msg = if passed {
            format!(
                "image size OK ({})",
                humansize::format_size(img.summary.total_size, humansize::BINARY)
            )
        } else {
            format!(
                "image size {} exceeds limit {}",
                humansize::format_size(img.summary.total_size, humansize::BINARY),
                limit_str
            )
        };
        let annotation = if !passed && is_github {
            Some(format!(
                "::error::image size {} exceeds limit {}",
                humansize::format_size(img.summary.total_size, humansize::BINARY),
                limit_str
            ))
        } else {
            None
        };
        CheckResult {
            passed,
            message: msg,
            annotation,
        }
    } else {
        CheckResult {
            passed: true,
            message: "no size limit set".into(),
            annotation: None,
        }
    };

    // Waste check
    let waste_check = if let Some(limit_str) = max_waste {
        let passed = if limit_str.ends_with('%') {
            // Percentage check
            let pct: f64 = limit_str.trim_end_matches('%').parse().unwrap_or(100.0);
            let waste_pct = if img.summary.total_size > 0 {
                (waste.total_waste as f64 / img.summary.total_size as f64) * 100.0
            } else {
                0.0
            };
            waste_pct <= pct
        } else {
            let limit = parse_size(limit_str)?;
            waste.total_waste <= limit
        };
        let msg = if passed {
            format!(
                "waste OK ({})",
                humansize::format_size(waste.total_waste, humansize::BINARY)
            )
        } else {
            format!(
                "waste {} exceeds limit {}",
                humansize::format_size(waste.total_waste, humansize::BINARY),
                limit_str
            )
        };
        let annotation = if !passed && is_github {
            Some(format!(
                "::error::waste {} exceeds limit {}",
                humansize::format_size(waste.total_waste, humansize::BINARY),
                limit_str
            ))
        } else {
            None
        };
        CheckResult {
            passed,
            message: msg,
            annotation,
        }
    } else {
        CheckResult {
            passed: true,
            message: "no waste limit set".into(),
            annotation: None,
        }
    };

    // Secrets check
    let secrets_check = if fail_on_secrets {
        let passed = secrets.high_count == 0;
        let msg = if passed {
            format!(
                "no high-severity secrets found ({} total findings)",
                secrets.findings.len()
            )
        } else {
            format!("{} high-severity secrets found", secrets.high_count)
        };
        let annotation = if !passed && is_github {
            Some(format!(
                "::error::{} high-severity secrets found",
                secrets.high_count
            ))
        } else {
            None
        };
        CheckResult {
            passed,
            message: msg,
            annotation,
        }
    } else {
        CheckResult {
            passed: true,
            message: "secrets check disabled".into(),
            annotation: None,
        }
    };

    let passed = size_check.passed && waste_check.passed && secrets_check.passed;

    let report = CheckReport {
        passed,
        image: img.summary,
        waste_check,
        secrets_check,
        size_check,
    };

    match format {
        OutputFormat::Json => json::print_json(&report)?,
        OutputFormat::Human => human::print_check(&report, use_color)?,
    }

    Ok(if passed { 0 } else { 2 })
}
