//! JSON rendering — just serialize and print.

use serde::Serialize;

/// Print any serializable report as pretty-printed JSON.
pub fn print_json<T: Serialize>(report: &T) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    println!("{}", json);
    Ok(())
}
