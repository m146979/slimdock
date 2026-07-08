//! Dockerfile heuristic analysis: suggestions for improvement.

use crate::dockerfile::{Dockerfile, Instruction};
use crate::report::{SuggestFinding, SuggestReport};

/// Analyze a Dockerfile and produce suggestions.
pub fn analyze_dockerfile(df: &Dockerfile) -> SuggestReport {
    let mut findings: Vec<SuggestFinding> = Vec::new();
    let lines: Vec<&str> = df.raw.lines().collect();

    for (i, inst) in df.instructions.iter().enumerate() {
        match &inst.kind {
            Instruction::Copy { .. } => {
                // COPY . . before any dependency install
                if let Instruction::Copy { src, .. } = &inst.kind {
                    if src == "." || src == "./" || src == ".." {
                        // Check if there's a dependency install later
                        let has_install_after = df.instructions[i + 1..].iter().any(|n| {
                            matches!(n.kind, Instruction::Run(ref cmd)
                                if cmd.contains("apt-get install")
                                    || cmd.contains("pip install")
                                    || cmd.contains("npm install")
                                    || cmd.contains("yarn install")
                                    || cmd.contains("cargo build"))
                        });
                        if has_install_after {
                            findings.push(SuggestFinding {
                                rule_id: "copy-before-install".into(),
                                line: inst.line,
                                message: "COPY . . before dependency install — copy lockfile/manifest first for better caching".into(),
                                before: Some(get_line(&lines, inst.line)),
                                after: Some("COPY package.json package-lock.json ./\nRUN npm ci\nCOPY . .".into()),
                            });
                        }
                    }
                }
            }
            Instruction::Run(ref cmd) => {
                // Multiple RUN apt-get
                if cmd.contains("apt-get update") || cmd.contains("apt-get install") {
                    if !cmd.contains("--no-install-recommends") {
                        findings.push(SuggestFinding {
                            rule_id: "apt-no-recommends".into(),
                            line: inst.line,
                            message: "apt-get install without --no-install-recommends — adds unnecessary packages".into(),
                            before: Some(get_line(&lines, inst.line)),
                            after: Some(
                                cmd.replace("apt-get install", "apt-get install --no-install-recommends")
                            ),
                        });
                    }
                    // Check for missing cache cleanup in same RUN
                    if cmd.contains("apt-get install")
                        && !cmd.contains("rm -rf /var/lib/apt/lists")
                        && !cmd.contains("apt-get clean")
                    {
                        findings.push(SuggestFinding {
                            rule_id: "apt-cache-cleanup".into(),
                            line: inst.line,
                            message: "apt-get install without cache cleanup — append '&& rm -rf /var/lib/apt/lists/*'".into(),
                            before: Some(get_line(&lines, inst.line)),
                            after: Some(format!("{} && rm -rf /var/lib/apt/lists/*", cmd)),
                        });
                    }
                }
                if cmd.contains("pip install") && !cmd.contains("--no-cache-dir") {
                    findings.push(SuggestFinding {
                        rule_id: "pip-no-cache-dir".into(),
                        line: inst.line,
                        message: "pip install without --no-cache-dir — caches left in image".into(),
                        before: Some(get_line(&lines, inst.line)),
                        after: Some(cmd.replace("pip install", "pip install --no-cache-dir")),
                    });
                }
                if cmd.contains("apk add") && !cmd.contains("--no-cache") {
                    findings.push(SuggestFinding {
                        rule_id: "apk-no-cache".into(),
                        line: inst.line,
                        message: "apk add without --no-cache — index left in image".into(),
                        before: Some(get_line(&lines, inst.line)),
                        after: Some(cmd.replace("apk add", "apk add --no-cache")),
                    });
                }
            }
            Instruction::Add { src, .. } => {
                // ADD where COPY suffices
                if !src.starts_with("http://")
                    && !src.starts_with("https://")
                    && !src.ends_with(".tar.gz")
                    && !src.ends_with(".tar")
                {
                    findings.push(SuggestFinding {
                        rule_id: "add-vs-copy".into(),
                        line: inst.line,
                        message: "ADD used where COPY suffices — ADD has implicit tar extraction and remote fetch".into(),
                        before: Some(get_line(&lines, inst.line)),
                        after: Some(get_line(&lines, inst.line).replace("ADD", "COPY")),
                    });
                }
            }
            _ => {}
        }
    }

    // Check FROM tags
    for inst in &df.instructions {
        if let Instruction::From { image, .. } = &inst.kind {
            if image.ends_with(":latest") || !image.contains(':') {
                findings.push(SuggestFinding {
                    rule_id: "from-latest-tag".into(),
                    line: inst.line,
                    message: format!(
                        "FROM uses 'latest' tag (or no tag) — pin to a specific version for reproducibility"
                    ),
                    before: Some(get_line(&lines, inst.line)),
                    after: None,
                });
            }
        }
    }

    // Multi-stage build suggestion: compiler tools without multi-stage
    let has_build_tools = df.instructions.iter().any(|inst| {
        matches!(&inst.kind, Instruction::Run(cmd)
            if cmd.contains("build-essential")
                || cmd.contains("gcc")
                || cmd.contains("cargo build")
                || cmd.contains("go build"))
    });
    let is_multi_stage = df
        .instructions
        .iter()
        .filter(|i| matches!(&i.kind, Instruction::From { .. }))
        .count()
        > 1;

    if has_build_tools && !is_multi_stage {
        findings.push(SuggestFinding {
            rule_id: "multi-stage-build".into(),
            line: 1,
            message:
                "Build tools installed in final image — use multi-stage build to reduce image size"
                    .into(),
            before: None,
            after: None,
        });
    }

    SuggestReport { findings }
}

fn get_line(lines: &[&str], line_num: usize) -> String {
    lines
        .get(line_num.saturating_sub(1))
        .unwrap_or(&"")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dockerfile::parse_dockerfile;

    #[test]
    fn detects_add_vs_copy() {
        let df = parse_dockerfile("FROM alpine\nADD config.json /app/\n");
        let report = analyze_dockerfile(&df);
        assert!(report.findings.iter().any(|f| f.rule_id == "add-vs-copy"));
    }

    #[test]
    fn detects_missing_no_install_recommends() {
        let df = parse_dockerfile("FROM ubuntu\nRUN apt-get install -y curl\n");
        let report = analyze_dockerfile(&df);
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "apt-no-recommends"));
    }

    #[test]
    fn detects_missing_pip_no_cache_dir() {
        let df = parse_dockerfile("FROM python:3\nRUN pip install flask\n");
        let report = analyze_dockerfile(&df);
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "pip-no-cache-dir"));
    }

    #[test]
    fn detects_from_latest() {
        let df = parse_dockerfile("FROM node:latest\nRUN echo hi\n");
        let report = analyze_dockerfile(&df);
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "from-latest-tag"));
    }

    #[test]
    fn no_suggestions_for_good_dockerfile() {
        let df = parse_dockerfile(
            "FROM node:20-alpine AS builder\n\
             RUN apk add --no-cache build-base\n\
             COPY package.json package-lock.json ./\n\
             RUN npm ci\n\
             COPY . .\n\
             RUN npm run build\n\
             FROM node:20-alpine\n\
             COPY --from=builder /app/dist /app\n\
             CMD [\"node\", \"/app/index.js\"]",
        );
        let report = analyze_dockerfile(&df);
        // Should have no "add-vs-copy" or "apt-no-recommends" suggestions
        assert!(!report.findings.iter().any(|f| f.rule_id == "add-vs-copy"));
    }
}
