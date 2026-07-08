//! Report structs: all analysis outputs, fully serializable.

use serde::{Deserialize, Serialize};

// --- Image Summary ---

/// Top-level image summary for `analyze` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageSummary {
    /// Image name/tag.
    pub name: String,
    /// Total compressed size in bytes.
    pub total_size: u64,
    /// Number of layers.
    pub layer_count: usize,
}

// --- Analyze Report ---

/// Full analysis report combining layer info and waste summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeReport {
    /// Image summary.
    pub image: ImageSummary,
    /// Per-layer details.
    pub layers: Vec<LayerInfo>,
    /// Waste report summary.
    pub waste: WasteReport,
    /// Secrets report summary.
    pub secrets: SecretReport,
}

/// Per-layer information for the analyze table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerInfo {
    /// Layer index.
    pub index: usize,
    /// Compressed size.
    pub size: u64,
    /// Dockerfile command that created this layer.
    pub created_by: String,
    /// Number of files in this layer.
    pub file_count: usize,
    /// Reclaimable bytes (waste detected in this layer).
    pub reclaimable: u64,
}

// --- Waste Report ---

/// Waste analysis report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WasteReport {
    /// Total reclaimable bytes.
    pub total_waste: u64,
    /// Waste grouped by cause.
    pub groups: Vec<WasteByCause>,
}

/// Waste findings grouped by cause.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasteByCause {
    /// Cause category (e.g. "deleted-by-whiteout", "junk-pattern").
    pub cause: String,
    /// Total size for this cause.
    pub total_size: u64,
    /// Individual findings.
    pub findings: Vec<WasteFinding>,
}

/// A single waste finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasteFinding {
    /// File path(s).
    pub path: String,
    /// Wasted bytes.
    pub size: u64,
    /// Cause category.
    pub cause: String,
    /// Human-readable description.
    pub description: String,
    /// Layer indices involved.
    pub layers: Vec<usize>,
}

// --- Secrets Report ---

/// Secrets scan report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretReport {
    /// All findings.
    pub findings: Vec<SecretFinding>,
    /// Count by severity.
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
}

/// Severity of a secret finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::High => write!(f, "HIGH"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::Low => write!(f, "LOW"),
        }
    }
}

/// A single secret finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    /// File path (or Dockerfile:line).
    pub path: String,
    /// Layer index where the secret was found.
    pub layer_index: usize,
    /// Rule identifier (e.g. "path-env-file").
    pub rule_id: String,
    /// Severity.
    pub severity: Severity,
    /// Human-readable description.
    pub description: String,
    /// Redacted preview (first 4 chars + `…`).
    pub redacted_preview: String,
    /// True if the secret was added then deleted in a later layer.
    pub deleted_later: bool,
}

// --- Suggest Report ---

/// Dockerfile suggestions report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuggestReport {
    /// All findings.
    pub findings: Vec<SuggestFinding>,
}

/// A single Dockerfile suggestion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuggestFinding {
    /// Rule identifier (e.g. "add-vs-copy").
    pub rule_id: String,
    /// Line number in the Dockerfile.
    pub line: usize,
    /// Human-readable message.
    pub message: String,
    /// The problematic line.
    pub before: Option<String>,
    /// Suggested replacement.
    pub after: Option<String>,
}

// --- Check Report ---

/// Combined check report for CI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReport {
    /// True if all checks passed.
    pub passed: bool,
    /// Image summary.
    pub image: ImageSummary,
    /// Waste check result.
    pub waste_check: CheckResult,
    /// Secrets check result.
    pub secrets_check: CheckResult,
    /// Size check result.
    pub size_check: CheckResult,
}

/// A single check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    /// Whether this specific check passed.
    pub passed: bool,
    /// Check description.
    pub message: String,
    /// GitHub Actions annotation (when GITHUB_ACTIONS=true).
    pub annotation: Option<String>,
}

/// Size unit for parsing CLI input.
pub fn parse_size(s: &str) -> anyhow::Result<u64> {
    let s = s.trim();
    let (num_str, suffix) = if let Some(pos) = s.find(|c: char| c.is_alphabetic()) {
        (&s[..pos], &s[pos..])
    } else {
        (s, "")
    };

    let num: f64 = num_str
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid number '{}': {}", num_str, e))?;

    let multiplier: u64 = match suffix.to_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1024,
        "m" | "mb" => 1024 * 1024,
        "g" | "gb" => 1024 * 1024 * 1024,
        "%" => 0, // Handle percentage separately
        _ => return Err(anyhow::anyhow!("unknown size suffix '{}'", suffix)),
    };

    if suffix.ends_with('%') {
        // Return percentage as-is; caller must interpret
        Ok((num * 100.0) as u64) // Store as percentage * 100
    } else {
        Ok((num * multiplier as f64) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sizes() {
        assert_eq!(parse_size("100").unwrap(), 100);
        assert_eq!(parse_size("1.5MB").unwrap(), 1_572_864);
        assert_eq!(parse_size("512KB").unwrap(), 524_288);
        assert_eq!(parse_size("2GB").unwrap(), 2_147_483_648);
    }

    #[test]
    fn report_serializes() {
        let report = WasteReport {
            total_waste: 1024,
            groups: vec![],
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("1024"));
    }
}
