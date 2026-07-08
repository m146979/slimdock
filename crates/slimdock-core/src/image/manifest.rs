//! OCI/Docker manifest + config parsing.
//!
//! Handles both docker-save format (manifest.json + <digest>/layer.tar)
//! and OCI image layout (index.json → manifest → config).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

/// Parsed container image config (history entries).
#[derive(Debug, Clone, Deserialize)]
pub struct ImageConfig {
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
}

/// A single history entry from the image config.
#[derive(Debug, Clone, Deserialize)]
pub struct HistoryEntry {
    #[serde(rename = "created_by")]
    pub created_by: Option<String>,
    #[serde(rename = "empty_layer")]
    pub empty_layer: Option<bool>,
}

/// Parsed manifest with layer digests and sizes.
#[derive(Debug, Clone)]
pub struct Manifest {
    /// Layer digests in order (sha256:...).
    digests: Vec<String>,
    /// Compressed sizes per layer.
    sizes: Vec<u64>,
    /// Repo tags from docker-save manifest.json.
    repo_tags: Vec<String>,
}

impl Manifest {
    /// Layer digests in order.
    pub fn layer_digests(&self) -> &[String] {
        &self.digests
    }

    /// Compressed sizes per layer.
    pub fn layer_sizes(&self) -> &[u64] {
        &self.sizes
    }

    /// Repo tags (e.g. `["myapp:latest"]`).
    pub fn repo_tags(&self) -> &[String] {
        &self.repo_tags
    }
}

// --- Docker-save format structs ---

#[derive(Debug, Deserialize)]
struct DockerSaveManifest {
    #[serde(default)]
    #[serde(rename = "RepoTags")]
    repo_tags: Vec<String>,
    #[serde(default)]
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DockerSaveConfig {
    #[serde(default)]
    #[serde(rename = "history")]
    history: Vec<HistoryEntry>,
}

// --- OCI layout structs ---

#[derive(Debug, Deserialize)]
struct OciIndex {
    #[serde(default)]
    manifests: Vec<OciIndexManifest>,
}

#[derive(Debug, Deserialize)]
struct OciIndexManifest {
    #[serde(rename = "digest")]
    digest: String,
    #[serde(rename = "annotations")]
    #[serde(default)]
    annotations: std::collections::HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(default)]
    #[serde(rename = "layers")]
    layers: Vec<OciLayerDesc>,
    #[serde(rename = "config")]
    config: OciDescriptor,
}

#[derive(Debug, Deserialize)]
struct OciLayerDesc {
    #[serde(rename = "digest")]
    digest: String,
    #[serde(rename = "size")]
    size: u64,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "digest")]
    digest: String,
}

#[derive(Debug, Deserialize)]
struct OciImageConfig {
    #[serde(default)]
    history: Vec<HistoryEntry>,
}

/// Detect and parse manifest + config from an unpacked image directory.
pub fn parse_manifest_and_config(root: &Path) -> Result<(Manifest, ImageConfig)> {
    // Try docker-save format first: manifest.json at root
    let manifest_json = root.join("manifest.json");
    if manifest_json.exists() {
        return parse_docker_save(root, &manifest_json);
    }
    // Try OCI layout: index.json
    let index_json = root.join("index.json");
    if index_json.exists() {
        return parse_oci_layout(root, &index_json);
    }
    anyhow::bail!("no manifest.json or index.json found in {}", root.display())
}

fn parse_docker_save(root: &Path, manifest_path: &Path) -> Result<(Manifest, ImageConfig)> {
    let raw = fs::read_to_string(manifest_path).context("reading manifest.json")?;
    let manifests: Vec<DockerSaveManifest> =
        serde_json::from_str(&raw).context("parsing manifest.json")?;
    let first = manifests
        .into_iter()
        .next()
        .context("manifest.json is empty")?;

    // Config lives alongside layers
    // Find config.json — it's the non-layer tarball
    let config_path = root.join("config.json");
    let config_raw = fs::read_to_string(&config_path).context("reading config.json")?;
    let config: DockerSaveConfig =
        serde_json::from_str(&config_raw).context("parsing config.json")?;

    let mut digests = Vec::new();
    let mut sizes = Vec::new();
    for layer_path in &first.layers {
        // layer_path is like "sha256:abc.../layer.tar"
        let full = root.join(layer_path);
        let size = fs::metadata(&full)
            .with_context(|| format!("stat {}", full.display()))?
            .len();
        // The digest is the directory name
        let digest = layer_path
            .split('/')
            .next()
            .unwrap_or(layer_path)
            .to_string();
        digests.push(digest);
        sizes.push(size);
    }

    let manifest = Manifest {
        digests,
        sizes,
        repo_tags: first.repo_tags,
    };

    let image_config = ImageConfig {
        history: config.history,
    };

    Ok((manifest, image_config))
}

fn parse_oci_layout(root: &Path, index_path: &Path) -> Result<(Manifest, ImageConfig)> {
    let raw = fs::read_to_string(index_path).context("reading index.json")?;
    let index: OciIndex = serde_json::from_str(&raw).context("parsing index.json")?;

    let first = index
        .manifests
        .into_iter()
        .next()
        .context("index.json has no manifests")?;

    let manifest_digest = &first.digest; // "sha256:..."
                                         // Resolve: blobs/sha256/<hex>/...
    let manifest_file = blob_path(root, manifest_digest);
    let manifest_raw = fs::read_to_string(&manifest_file)
        .with_context(|| format!("reading manifest blob {}", manifest_file.display()))?;
    let oci_manifest: OciManifest =
        serde_json::from_str(&manifest_raw).context("parsing OCI manifest")?;

    // Config
    let config_digest = &oci_manifest.config.digest;
    let config_file = blob_path(root, config_digest);
    let config_raw = fs::read_to_string(&config_file)
        .with_context(|| format!("reading config blob {}", config_file.display()))?;
    let oci_config: OciImageConfig =
        serde_json::from_str(&config_raw).context("parsing OCI config")?;

    let mut digests = Vec::new();
    let mut sizes = Vec::new();
    for layer in &oci_manifest.layers {
        digests.push(layer.digest.clone());
        sizes.push(layer.size);
    }

    let tag = first
        .annotations
        .get("org.opencontainers.image.title")
        .cloned()
        .unwrap_or_else(|| "(untagged)".into());

    let manifest = Manifest {
        digests,
        sizes,
        repo_tags: vec![tag],
    };

    let image_config = ImageConfig {
        history: oci_config.history,
    };

    Ok((manifest, image_config))
}

/// Convert "sha256:abc..." → root/blobs/sha256/abc...
fn blob_path(root: &Path, digest: &str) -> PathBuf {
    let parts: Vec<&str> = digest.splitn(2, ':').collect();
    let algo = parts.get(0).unwrap_or(&"sha256");
    let hash = parts.get(1).unwrap_or(&digest);
    root.join("blobs").join(algo).join(hash)
}

use std::path::PathBuf;
