//! `slimdock analyze` command.

use anyhow::Result;
use rayon::prelude::*;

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

    let digests: Vec<String> = img.layers.iter().map(|l| l.digest.clone()).collect();

    // Phase 1: Parallel layer indexing (rayon)
    // Each layer is processed independently: extract layer.tar, stream entries,
    // compute content hashes, scan for secrets. This is the expensive I/O part.
    let indexed: Vec<(usize, Vec<slimdock_core::image::source::LayerEntry>)> = img
        .layers
        .par_iter()
        .map(|layer| {
            let entries = source.stream_layer(layer.index, &digests)?;
            Ok((layer.index, entries))
        })
        .collect::<Result<Vec<_>>>()?;

    // Phase 2: Sequential FsTree replay (must respect layer order)
    let mut tree = FsTree::default();
    let mut layer_infos: Vec<LayerInfo> = Vec::new();

    // indexed is in par_iter order which matches layer order since we iterate
    // over img.layers in order. But to be safe, sort by index.
    let mut indexed = indexed;
    indexed.sort_by_key(|(idx, _)| *idx);

    for (idx, entries) in indexed {
        let file_count = entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_whiteout && !e.is_opaque_whiteout)
            .count();
        tree.apply_layer(idx, &entries);

        if let Some(layer) = img.layers.get(idx) {
            layer_infos.push(LayerInfo {
                index: idx,
                size: layer.size,
                created_by: layer.created_by.clone(),
                file_count,
                reclaimable: 0,
            });
        }
    }

    let waste = detect_waste(&tree, &img.layers);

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
        OutputFormat::Json => json::print_json(&report)?,
        OutputFormat::Human => human::print_analyze(&report, use_color)?,
    }

    Ok(0)
}
