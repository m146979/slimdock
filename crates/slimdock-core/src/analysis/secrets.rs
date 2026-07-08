//! Secret/sensitive-file detection: path rules + content regex.

use regex::Regex;
use std::sync::OnceLock;

use crate::fs_tree::FsTree;
use crate::report::{SecretFinding, SecretReport, Severity};

// Path-based patterns: (glob-like substring, severity, rule id)
const PATH_RULES: &[(&str, Severity, &str)] = &[
    (".env", Severity::High, "path-env-file"),
    ("id_rsa", Severity::High, "path-ssh-key"),
    ("id_ed25519", Severity::High, "path-ssh-key"),
    (".pem", Severity::High, "path-pem-file"),
    (".p12", Severity::High, "path-pkcs12"),
    (".pfx", Severity::High, "path-pkcs12"),
    (".npmrc", Severity::Medium, "path-npmrc"),
    (".git-credentials", Severity::High, "path-git-credentials"),
    (".aws/credentials", Severity::High, "path-aws-credentials"),
    (".docker/config.json", Severity::High, "path-docker-config"),
    (".kube/config", Severity::High, "path-kube-config"),
    ("shadow", Severity::High, "path-shadow-file"),
    ("htpasswd", Severity::High, "path-htpasswd"),
];

// Content-based regex patterns
pub struct ContentRule {
    pub regex: Regex,
    pub severity: Severity,
    pub rule_id: &'static str,
    pub description: &'static str,
}

static CONTENT_RULES: OnceLock<Vec<ContentRule>> = OnceLock::new();

pub fn get_content_rules() -> &'static Vec<ContentRule> {
    CONTENT_RULES.get_or_init(|| {
        vec![
            ContentRule {
                regex: Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
                severity: Severity::High,
                rule_id: "content-aws-access-key",
                description: "AWS access key ID",
            },
            ContentRule {
                regex: Regex::new(r"-----BEGIN .* PRIVATE KEY-----").unwrap(),
                severity: Severity::High,
                rule_id: "content-private-key",
                description: "Private key header",
            },
            ContentRule {
                regex: Regex::new(r"ghp_[A-Za-z0-9]{36}").unwrap(),
                severity: Severity::High,
                rule_id: "content-github-token",
                description: "GitHub personal access token",
            },
            ContentRule {
                regex: Regex::new(r"gho_[A-Za-z0-9]{36}").unwrap(),
                severity: Severity::Medium,
                rule_id: "content-github-oauth",
                description: "GitHub OAuth token",
            },
            ContentRule {
                regex: Regex::new(
                    r"(?i)(api[_-]?key|secret|token|passwd|password)\s*[=:]\s*\S{8,}",
                )
                .unwrap(),
                severity: Severity::Medium,
                rule_id: "content-high-entropy-assignment",
                description: "High-entropy secret assignment",
            },
        ]
    })
}

/// Scan for secrets in the filesystem tree.
pub fn detect_secrets(tree: &FsTree) -> SecretReport {
    let mut findings: Vec<SecretFinding> = Vec::new();

    for node in tree.active_files() {
        let path = &node.path;
        for (pattern, severity, rule_id) in PATH_RULES {
            if path.contains(pattern) {
                findings.push(SecretFinding {
                    path: path.clone(),
                    layer_index: node.last_layer,
                    rule_id: rule_id.to_string(),
                    severity: severity.clone(),
                    description: format!("Sensitive file detected: {}", pattern),
                    redacted_preview: redact_path(path),
                    deleted_later: false,
                });
            }
        }
    }

    // Check for secrets that were deleted (added then whiteouted)
    for node in tree.deleted_files() {
        let path = &node.path;
        for (pattern, _, rule_id) in PATH_RULES {
            if path.contains(pattern) {
                findings.push(SecretFinding {
                    path: path.clone(),
                    layer_index: node.deleted_by_layer.unwrap_or(0),
                    rule_id: rule_id.to_string(),
                    severity: Severity::High,
                    description: format!(
                        "Sensitive file '{}' was deleted but is still extractable from earlier layer",
                        pattern
                    ),
                    redacted_preview: redact_path(path),
                    deleted_later: true,
                });
            }
        }
    }

    // Content-based secrets from layer streaming
    for (path, cs) in tree.all_content_secrets() {
        findings.push(SecretFinding {
            path: path.to_string(),
            layer_index: 0, // layer info not carried; use path as identifier
            rule_id: cs.rule_id.clone(),
            severity: cs.severity.clone(),
            description: cs.description.clone(),
            redacted_preview: cs.redacted_preview.clone(),
            deleted_later: false,
        });
    }

    let high_count = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Low)
        .count();

    SecretReport {
        findings,
        high_count,
        medium_count,
        low_count,
    }
}

/// Scan Dockerfile content for secret-related issues.
pub fn detect_dockerfile_secrets(content: &str) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    let env_arg_re = Regex::new(
        r#"(?i)(ENV|ARG)\s+(\w*(?:SECRET|KEY|TOKEN|PASSWORD|CREDENTIAL|API_KEY)\w*)\s*=\s*(.+)"#,
    )
    .unwrap();

    for (line_num, line) in content.lines().enumerate() {
        if let Some(caps) = env_arg_re.captures(line) {
            let var_name = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            findings.push(SecretFinding {
                path: format!("Dockerfile:{}", line_num + 1),
                layer_index: 0,
                rule_id: "dockerfile-env-secret".into(),
                severity: Severity::High,
                description: format!(
                    "Secret-like variable '{}' set via ENV/ARG — use build secrets or runtime injection instead",
                    var_name
                ),
                redacted_preview: redact_value(
                    caps.get(3).map(|m| m.as_str()).unwrap_or(""),
                ),
                deleted_later: false,
            });
        }
    }
    findings
}

/// Redact a file path for display (show first 8 chars + `…`).
fn redact_path(path: &str) -> String {
    if path.len() <= 8 {
        format!("{}…", path)
    } else {
        format!("{}…", &path[..8])
    }
}

/// Redact a secret value (show first 4 chars + `…`).
fn redact_value(val: &str) -> String {
    let clean = val.trim();
    if clean.len() <= 4 {
        format!("{}…", clean)
    } else {
        format!("{}…", &clean[..4])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_tree::FsTree;
    use crate::image::source::LayerEntry;

    #[test]
    fn path_rules_detect_env_file() {
        let mut tree = FsTree::default();
        tree.apply_layer(
            0,
            &[LayerEntry {
                path: "app/.env".into(),
                size: 100,
                is_whiteout: false,
                is_opaque_whiteout: false,
                whiteout_target: None,
                content_hash: None,
                is_dir: false,
                content_secrets: Vec::new(),
            }],
        );

        let report = detect_secrets(&tree);
        assert!(!report.findings.is_empty());
        assert!(report.findings.iter().any(|f| f.rule_id == "path-env-file"));
    }

    #[test]
    fn path_rules_detect_ssh_key() {
        let mut tree = FsTree::default();
        tree.apply_layer(
            0,
            &[LayerEntry {
                path: "root/.ssh/id_rsa".into(),
                size: 2048,
                is_whiteout: false,
                is_opaque_whiteout: false,
                whiteout_target: None,
                content_hash: None,
                is_dir: false,
                content_secrets: Vec::new(),
            }],
        );

        let report = detect_secrets(&tree);
        assert!(report.findings.iter().any(|f| f.rule_id == "path-ssh-key"));
    }

    #[test]
    fn deleted_secret_flagged() {
        let mut tree = FsTree::default();
        tree.apply_layer(
            0,
            &[LayerEntry {
                path: ".env".into(),
                size: 100,
                is_whiteout: false,
                is_opaque_whiteout: false,
                whiteout_target: None,
                content_hash: None,
                is_dir: false,
                content_secrets: Vec::new(),
            }],
        );
        tree.apply_layer(
            1,
            &[LayerEntry {
                path: ".wh..env".into(),
                size: 0,
                is_whiteout: true,
                is_opaque_whiteout: false,
                whiteout_target: Some(".env".into()),
                content_hash: None,
                is_dir: false,
                content_secrets: Vec::new(),
            }],
        );

        let report = detect_secrets(&tree);
        assert!(report.findings.iter().any(|f| f.deleted_later));
    }

    #[test]
    fn dockerfile_env_secret() {
        let content = "ENV API_KEY=supersecret123456\nRUN apt-get update";
        let findings = detect_dockerfile_secrets(content);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].rule_id == "dockerfile-env-secret");
    }

    #[test]
    fn redact_value_shows_four_chars() {
        assert_eq!(redact_value("secret123"), "secr…");
    }
}
