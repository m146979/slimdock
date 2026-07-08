//! Human-readable rendering with tables and colors.

use comfy_table::{presets::UTF8_FULL, Cell, Color, Table};
use owo_colors::OwoColorize;

use slimdock_core::report::{AnalyzeReport, CheckReport, SecretReport, SuggestReport, WasteReport};

/// Print the `analyze` report in human format.
pub fn print_analyze(report: &AnalyzeReport, use_color: bool) -> anyhow::Result<()> {
    println!(
        "\n  IMAGE {} — {} total, {} layers\n",
        bold(&report.image.name, use_color),
        size_str(report.image.total_size),
        report.image.layer_count
    );

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        Cell::new("LAYER"),
        Cell::new("SIZE"),
        Cell::new("FILES"),
        Cell::new("COMMAND"),
        Cell::new(""),
    ]);

    for li in &report.layers {
        let mut row = vec![
            Cell::new(format!("#{}", li.index)),
            Cell::new(size_str(li.size)),
            Cell::new(li.file_count),
            Cell::new(truncate(&li.created_by, 60)),
        ];

        if li.reclaimable > 0 {
            let msg = format!("⚠ {} reclaimable", size_str(li.reclaimable));
            if use_color {
                row.push(Cell::new(msg).fg(Color::Yellow));
            } else {
                row.push(Cell::new(msg));
            }
        } else {
            row.push(Cell::new(""));
        }

        table.add_row(row);
    }

    println!("  {}", table);

    if report.waste.total_waste > 0 {
        println!(
            "\n  {} Total waste: {}",
            "→".red_if(use_color),
            red(&size_str(report.waste.total_waste), use_color)
        );
    }
    if report.secrets.findings.is_empty() {
        println!("  {} No secrets detected", "✓".green_if(use_color));
    } else {
        println!(
            "  {} {} secret findings ({} high, {} medium, {} low)",
            "⚠".red_if(use_color),
            report.secrets.findings.len(),
            report.secrets.high_count,
            report.secrets.medium_count,
            report.secrets.low_count
        );
    }
    println!();
    Ok(())
}

/// Print the `waste` report.
pub fn print_waste(report: &WasteReport, use_color: bool) -> anyhow::Result<()> {
    println!(
        "\n  WASTE REPORT — {} total reclaimable\n",
        red(&size_str(report.total_waste), use_color)
    );

    if report.groups.is_empty() {
        println!("  No waste detected. Image looks clean!\n");
        return Ok(());
    }

    for group in &report.groups {
        println!(
            "  {} {} ({})",
            "▸".yellow_if(use_color),
            bold(&group.cause, use_color),
            size_str(group.total_size)
        );
        for f in &group.findings {
            println!(
                "    {} {} — {}",
                "·",
                f.path,
                dim(&size_str(f.size), use_color)
            );
        }
        println!();
    }

    println!(
        "  {} Reclaimable: {}\n",
        "→".red_if(use_color),
        red(&size_str(report.total_waste), use_color)
    );
    Ok(())
}

/// Print the `secrets` report.
pub fn print_secrets(report: &SecretReport, use_color: bool) -> anyhow::Result<()> {
    println!(
        "\n  SECRETS REPORT — {} findings ({} high, {} medium, {} low)\n",
        report.findings.len(),
        report.high_count,
        report.medium_count,
        report.low_count,
    );

    if report.findings.is_empty() {
        println!("  {} No secrets detected\n", "✓".green_if(use_color));
        return Ok(());
    }

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        Cell::new("SEVERITY"),
        Cell::new("RULE"),
        Cell::new("PATH"),
        Cell::new("PREVIEW"),
        Cell::new("NOTE"),
    ]);

    for f in &report.findings {
        use slimdock_core::report::Severity;
        let sev_cell = match f.severity {
            Severity::High => Cell::new("HIGH").fg(Color::Red),
            Severity::Medium => Cell::new("MED").fg(Color::Yellow),
            Severity::Low => Cell::new("LOW").fg(Color::DarkGrey),
        };
        let note = if f.deleted_later {
            "DELETED BUT EXTRACTABLE".to_string()
        } else {
            String::new()
        };

        let row = vec![
            sev_cell,
            Cell::new(&f.rule_id),
            Cell::new(truncate(&f.path, 50)),
            Cell::new(&f.redacted_preview),
            if !note.is_empty() && use_color {
                Cell::new(note).fg(Color::Red)
            } else {
                Cell::new(note)
            },
        ];
        table.add_row(row);
    }

    println!("  {}", table);
    println!();
    Ok(())
}

/// Print the `suggest` report.
pub fn print_suggest(report: &SuggestReport, use_color: bool) -> anyhow::Result<()> {
    println!(
        "\n  DOCKERFILE SUGGESTIONS — {} findings\n",
        report.findings.len()
    );

    if report.findings.is_empty() {
        println!(
            "  {} No suggestions — Dockerfile looks good!\n",
            "✓".green_if(use_color)
        );
        return Ok(());
    }

    for f in &report.findings {
        println!(
            "  {} line {}: {} {}",
            "▸".yellow_if(use_color),
            f.line,
            bold(&f.rule_id, use_color),
            f.message
        );
        if let Some(ref before) = f.before {
            println!("    {} {}", "-".red_if(use_color), dim(before, use_color));
        }
        if let Some(ref after) = f.after {
            println!(
                "    {} {}",
                "+".green_if(use_color),
                after.green_if(use_color)
            );
        }
        println!();
    }
    Ok(())
}

/// Print the `check` report.
pub fn print_check(report: &CheckReport, use_color: bool) -> anyhow::Result<()> {
    println!(
        "\n  CHECK REPORT — {}\n",
        if report.passed {
            "ALL PASSED ✓".green_if(use_color).to_string()
        } else {
            "FAILED ✗".red_if(use_color).to_string()
        }
    );

    print_check_result("size", &report.size_check, use_color);
    print_check_result("waste", &report.waste_check, use_color);
    print_check_result("secrets", &report.secrets_check, use_color);

    for check in [
        &report.size_check,
        &report.waste_check,
        &report.secrets_check,
    ] {
        if let Some(ref ann) = check.annotation {
            println!("{}", ann);
        }
    }

    println!();
    Ok(())
}

fn print_check_result(label: &str, result: &slimdock_core::report::CheckResult, use_color: bool) {
    let icon = if result.passed {
        "✓".green_if(use_color).to_string()
    } else {
        "✗".red_if(use_color).to_string()
    };
    println!("  {} {}: {}", icon, label, result.message);
}

fn size_str(bytes: u64) -> String {
    humansize::format_size(bytes, humansize::BINARY)
}

fn bold(s: &str, use_color: bool) -> String {
    if use_color {
        s.bold().to_string()
    } else {
        s.to_string()
    }
}

fn red(s: &str, use_color: bool) -> String {
    if use_color {
        s.red().to_string()
    } else {
        s.to_string()
    }
}

fn dim(s: &str, use_color: bool) -> String {
    if use_color {
        s.dimmed().to_string()
    } else {
        s.to_string()
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max - 1])
    }
}

trait ColorIf {
    fn green_if(self, yes: bool) -> String;
    fn red_if(self, yes: bool) -> String;
    fn yellow_if(self, yes: bool) -> String;
}

impl ColorIf for &str {
    fn green_if(self, yes: bool) -> String {
        if yes {
            self.green().to_string()
        } else {
            self.to_string()
        }
    }
    fn red_if(self, yes: bool) -> String {
        if yes {
            self.red().to_string()
        } else {
            self.to_string()
        }
    }
    fn yellow_if(self, yes: bool) -> String {
        if yes {
            self.yellow().to_string()
        } else {
            self.to_string()
        }
    }
}
