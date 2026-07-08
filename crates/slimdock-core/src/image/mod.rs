//! Image loading and OCI/Docker manifest parsing.

pub mod layer;
pub mod manifest;
pub mod source;

pub use layer::Layer;
pub use manifest::{ImageConfig, Manifest};
pub use source::ImageSource;

use std::path::Path;

use anyhow::{Context, Result};

use crate::report::ImageSummary;

/// A fully loaded container image with ordered layers and history.
#[derive(Debug, Clone)]
pub struct Image {
    /// Image metadata from config.
    pub summary: ImageSummary,
    /// Ordered layers (index 0 = bottom).
    pub layers: Vec<Layer>,
}

/// Load an image from a tarball path (docker-save or OCI layout).
pub fn load_image(path: &Path) -> Result<Image> {
    let source = ImageSource::from_path(path)?;
    load_from_source(source)
}

/// Load an image from a source (path or docker export).
pub fn load_from_source(source: ImageSource) -> Result<Image> {
    let (manifest, config) = source
        .parse_manifest_and_config()
        .context("parsing manifest + config")?;

    let history = config.history.clone();
    let repo_tags = manifest.repo_tags();

    let mut layers: Vec<Layer> = Vec::new();
    let mut layer_idx = 0;

    for hist_entry in &history {
        let empty = hist_entry.empty_layer.unwrap_or(false);
        if empty {
            continue;
        }
        if layer_idx >= manifest.layer_digests().len() {
            anyhow::bail!(
                "history/layers mismatch: history has more non-empty entries than layers"
            );
        }
        let digest = manifest.layer_digests()[layer_idx].clone();
        let layer_size = manifest.layer_sizes().get(layer_idx).copied().unwrap_or(0);
        let created_by = hist_entry.created_by.clone().unwrap_or_default();

        layers.push(Layer {
            index: layer_idx,
            digest,
            size: layer_size,
            created_by,
        });
        layer_idx += 1;
    }

    // If history is shorter than layers, add remaining layers without commands
    for i in layer_idx..manifest.layer_digests().len() {
        layers.push(Layer {
            index: i,
            digest: manifest.layer_digests()[i].clone(),
            size: manifest.layer_sizes().get(i).copied().unwrap_or(0),
            created_by: String::new(),
        });
    }

    let total_size: u64 = layers.iter().map(|l| l.size).sum();

    let summary = ImageSummary {
        name: repo_tags
            .first()
            .cloned()
            .unwrap_or_else(|| "(untagged)".into()),
        total_size,
        layer_count: layers.len(),
    };

    Ok(Image { summary, layers })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_summary_fields() {
        let s = ImageSummary {
            name: "test:latest".into(),
            total_size: 1024,
            layer_count: 3,
        };
        assert_eq!(s.layer_count, 3);
        assert_eq!(s.total_size, 1024);
    }
}
