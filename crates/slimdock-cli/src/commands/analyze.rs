//! `slimdock analyze` command.

use anyhow::Result;

use slimdock_core::analysis::secrets::detect_secrets;
use slimdock_core::analysis::waste::detect_waste;
use slimdock_core::fs_tree::FsTree;
use slimdock_core::image;
use slimdock_core::report::{AnalyzeReport, LayerInfo};

use crate::render::{human, json};
use crate::OutputFormat;

/// Run the `analyze` command.
pub fn analyze(
    image_ref: &str,
    format: &OutputFormat,
    quiet: bool,
    use_color: bool,
) -> Result<i32> {
    let source = image::ImageSource::detect(image_ref)?;
    let img = image::load_from_source(source.clone())?;

    if !quiet {
        eprintln!(
            "Analyzing {} — {} layers, {} total",
            img.summary.name,
            img.summary.layer_count,
            humansize::format_size(img.summary.total_size, humansize::BINARY)
        );
    }

    // Index each layer and build FsTree
    let digests: Vec<String> = img.layers.iter().map(|l| l.digest.clone()).collect();
    let mut tree = FsTree::default();
    let mut layer_infos: Vec<LayerInfo> = Vec::new();

    for layer in &img.layers {
        let entries = source.stream_layer(layer.index, &digests)?;
        let file_count = entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_whiteout && !e.is_opaque_whiteout)
            .count();
        tree.apply_layer(layer.index, &entries);

        layer_infos.push(LayerInfo {
            index: layer.index,
            size: layer.size,
            created_by: layer.created_by.clone(),
            file_count,
            reclaimable: 0, // computed after waste analysis
        });
    }

    let waste = detect_waste(&tree, &img.layers);

    // Map waste back to layers
    for finding in &waste.groups {
        for wf in &finding.findings {
            for &layer_idx in &wf.layers {
                if let Some(li) = layer_infos.get_mut(layer_idx) {
                    li.reclaimable += wf.size / wf.layers.len() as u64;
                }
            }
        }
    }

    let secrets = detect_secrets(&tree);

    let report = AnalyzeReport {
        image: img.summary.clone(),
        layers: layer_infos,
        waste,
        secrets,
    };

    match format {
        OutputFormat::Json => {
            json::print_json(&report)?;
        }
        OutputFormat::Human => {
            human::print_analyze(&report, use_color)?;
        }
    }

    Ok(0)
}
