//! Minimal Dockerfile parser: extracts instructions and their line numbers.

/// A parsed Dockerfile instruction with its line number.
#[derive(Debug, Clone)]
pub struct ParsedInstruction {
    /// Line number (1-based).
    pub line: usize,
    /// The instruction kind.
    pub kind: Instruction,
}

/// Dockerfile instruction kinds.
#[derive(Debug, Clone)]
pub enum Instruction {
    /// `FROM image[:tag] [AS name]`
    From {
        image: String,
        alias: Option<String>,
    },
    /// `RUN command`
    Run(String),
    /// `COPY src dest`
    Copy { src: String, dest: String },
    /// `ADD src dest`
    Add { src: String, dest: String },
    /// `ENV KEY=VALUE`
    Env { key: String, value: String },
    /// `ARG KEY[=VALUE]`
    Arg { key: String, value: Option<String> },
    /// `WORKDIR path`
    Workdir(String),
    /// `EXPOSE port`
    Expose(String),
    /// `CMD [...]` or `CMD command`
    Cmd(String),
    /// `ENTRYPOINT [...]` or `ENTRYPOINT command`
    Entrypoint(String),
    /// `USER user`
    User(String),
    /// `LABEL key=value`
    Label(String),
    /// Other / unrecognized instruction.
    Other(String),
}

/// Parsed Dockerfile.
#[derive(Debug, Clone)]
pub struct Dockerfile {
    /// Original raw content.
    pub raw: String,
    /// Parsed instructions with line numbers.
    pub instructions: Vec<ParsedInstruction>,
}

/// Parse a Dockerfile string into structured instructions.
pub fn parse_dockerfile(content: &str) -> Dockerfile {
    let mut instructions = Vec::new();
    let mut line_num = 0;

    // Simple state: skip comments, handle line continuation
    let mut continuation = String::new();
    let mut in_continuation = false;

    for line in content.lines() {
        line_num += 1;
        let trimmed = line.trim();

        // Skip empty lines and comments
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Handle line continuation
        if in_continuation {
            continuation.push(' ');
            continuation.push_str(trimmed);
            if trimmed.ends_with('\\') {
                continuation.truncate(continuation.trim_end_matches('\\').len());
                continue;
            }
            // Parse the accumulated continuation
            let full_line = continuation.clone();
            continuation.clear();
            in_continuation = false;
            if let Some(inst) = parse_instruction(line_num, &full_line) {
                instructions.push(inst);
            }
            continue;
        }

        if trimmed.ends_with('\\') {
            continuation = trimmed.trim_end_matches('\\').to_string();
            in_continuation = true;
            continue;
        }

        if let Some(inst) = parse_instruction(line_num, trimmed) {
            instructions.push(inst);
        }
    }

    // Handle pending continuation
    if !continuation.is_empty() {
        if let Some(inst) = parse_instruction(line_num, &continuation) {
            instructions.push(inst);
        }
    }

    Dockerfile {
        raw: content.to_string(),
        instructions,
    }
}

fn parse_instruction(line: usize, raw: &str) -> Option<ParsedInstruction> {
    let parts: Vec<&str> = raw.splitn(2, |c: char| c.is_whitespace()).collect();
    if parts.is_empty() {
        return None;
    }

    let kind = match parts[0].to_uppercase().as_str() {
        "FROM" => {
            let rest = parts.get(1).unwrap_or(&"");
            let mut tokens = rest.split_whitespace();
            let image = tokens.next().unwrap_or("").to_string();
            let alias = tokens
                .by_ref()
                .skip_while(|t| !t.eq_ignore_ascii_case("AS"))
                .nth(1)
                .map(|s| s.to_string());
            Instruction::From { image, alias }
        }
        "RUN" => Instruction::Run(parts.get(1).unwrap_or(&"").to_string()),
        "COPY" => {
            let rest = parts.get(1).unwrap_or(&"");
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            Instruction::Copy {
                src: tokens.first().unwrap_or(&"").to_string(),
                dest: tokens.get(1).unwrap_or(&"").to_string(),
            }
        }
        "ADD" => {
            let rest = parts.get(1).unwrap_or(&"");
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            Instruction::Add {
                src: tokens.first().unwrap_or(&"").to_string(),
                dest: tokens.get(1).unwrap_or(&"").to_string(),
            }
        }
        "ENV" => {
            let rest = parts.get(1).unwrap_or(&"");
            let (key, value) = if let Some(eq_pos) = rest.find('=') {
                (
                    rest[..eq_pos].trim().to_string(),
                    rest[eq_pos + 1..].trim().to_string(),
                )
            } else {
                (rest.trim().to_string(), String::new())
            };
            Instruction::Env { key, value }
        }
        "ARG" => {
            let rest = parts.get(1).unwrap_or(&"");
            let (key, value) = if let Some(eq_pos) = rest.find('=') {
                (
                    rest[..eq_pos].trim().to_string(),
                    Some(rest[eq_pos + 1..].trim().to_string()),
                )
            } else {
                (rest.trim().to_string(), None)
            };
            Instruction::Arg { key, value }
        }
        "WORKDIR" => Instruction::Workdir(parts.get(1).unwrap_or(&"").to_string()),
        "EXPOSE" => Instruction::Expose(parts.get(1).unwrap_or(&"").to_string()),
        "CMD" => Instruction::Cmd(parts.get(1).unwrap_or(&"").to_string()),
        "ENTRYPOINT" => Instruction::Entrypoint(parts.get(1).unwrap_or(&"").to_string()),
        "USER" => Instruction::User(parts.get(1).unwrap_or(&"").to_string()),
        "LABEL" => Instruction::Label(parts.get(1).unwrap_or(&"").to_string()),
        other => Instruction::Other(format!("{} {}", other, parts.get(1).unwrap_or(&""))),
    };

    Some(ParsedInstruction { line, kind })
}

/// Parse a Dockerfile from a path.
pub fn parse_dockerfile_from_path(path: &std::path::Path) -> anyhow::Result<Dockerfile> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("reading {}: {}", path.display(), e))?;
    Ok(parse_dockerfile(&content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_dockerfile() {
        let df = parse_dockerfile(
            "FROM ubuntu:22.04\n\
             RUN apt-get update && apt-get install -y curl\n\
             COPY . /app\n\
             WORKDIR /app\n\
             CMD [\"node\", \"index.js\"]",
        );
        assert_eq!(df.instructions.len(), 5);
        assert!(matches!(df.instructions[0].kind, Instruction::From { .. }));
    }

    #[test]
    fn parse_multi_stage() {
        let df = parse_dockerfile(
            "FROM node:20 AS builder\n\
             RUN npm run build\n\
             FROM nginx:alpine\n\
             COPY --from=builder /app/dist /usr/share/nginx/html",
        );
        let froms: Vec<_> = df
            .instructions
            .iter()
            .filter(|i| matches!(&i.kind, Instruction::From { .. }))
            .collect();
        assert_eq!(froms.len(), 2);
    }

    #[test]
    fn parse_env_arg() {
        let df = parse_dockerfile("ENV FOO=bar\nARG BAZ=qux\n");
        assert!(matches!(&df.instructions[0].kind, Instruction::Env { key, .. } if key == "FOO"));
        assert!(matches!(&df.instructions[1].kind, Instruction::Arg { key, .. } if key == "BAZ"));
    }

    #[test]
    fn from_alias() {
        let df = parse_dockerfile("FROM rust:latest AS builder\n");
        if let Instruction::From { image, alias } = &df.instructions[0].kind {
            assert_eq!(image, "rust:latest");
            assert_eq!(alias.as_deref(), Some("builder"));
        } else {
            panic!("expected From instruction");
        }
    }

    #[test]
    fn comments_and_blanks_ignored() {
        let df = parse_dockerfile("# this is a comment\n\nFROM alpine\n# another\nRUN echo hi\n");
        assert_eq!(df.instructions.len(), 2);
    }
}
