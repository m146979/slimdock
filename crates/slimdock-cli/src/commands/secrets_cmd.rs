//! `slimdock secrets` command.

use anyhow::Result;

use slimdock_core::analysis::secrets::detect_secrets;
use slimdock_core::fs_tree::FsTree;
use slimdock_core::image;

use crate::render::{human, json};
use crate::OutputFormat;

/// Run the `secrets` command.
pub fn secrets(
    image_ref: &str,
    format: &OutputFormat,
    quiet: bool,
    use_color: bool,
) -> Result<i32> {
    let source = image::ImageSource::detect(image_ref)?;
    let img = image::load_from_source(source.clone())?;

    if !quiet {
        eprintln!("Scanning secrets in {}...", img.summary.name);
    }

    let digests: Vec<String> = img.layers.iter().map(|l| l.digest.clone()).collect();
    let mut tree = FsTree::default();

    for layer in &img.layers {
        let entries = source.stream_layer(layer.index, &digests)?;
        tree.apply_layer(layer.index, &entries);
    }

    let report = detect_secrets(&tree);

    match format {
        OutputFormat::Json => json::print_json(&report)?,
        OutputFormat::Human => human::print_secrets(&report, use_color)?,
    }

    Ok(0)
}
