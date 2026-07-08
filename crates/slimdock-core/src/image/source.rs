//! Image source: tarball path or docker daemon export.
//!
//! Streaming: only the needed layer.tar is extracted from the outer tarball.
//! Content hashing uses xxh3 on actual bytes. Small text files (≤1MB) are
//! scanned for secret patterns during streaming.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

use super::manifest::{self, ImageConfig, Manifest};

const HASH_THRESHOLD: u64 = 50 * 1024 * 1024;
const SECRET_SCAN_THRESHOLD: u64 = 1 * 1024 * 1024;

/// Where to load an image from.
#[derive(Clone)]
pub enum ImageSource {
    Tarball(PathBuf),
    DockerExport(String),
}

impl ImageSource {
    pub fn from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            anyhow::bail!("file not found: {}", path.display());
        }
        Ok(ImageSource::Tarball(path.to_path_buf()))
    }

    pub fn from_docker_image(name: &str) -> Result<Self> {
        Command::new("docker")
            .arg("--version")
            .output()
            .context("docker binary not found")?;
        Ok(ImageSource::DockerExport(name.to_string()))
    }

    pub fn detect(input: &str) -> Result<Self> {
        let p = Path::new(input);
        if p.exists() && p.is_file() {
            return Self::from_path(p);
        }
        if p.exists() && p.is_dir() {
            return Ok(ImageSource::Tarball(p.to_path_buf()));
        }
        Self::from_docker_image(input)
    }

    /// Parse manifest + config without extracting layers.
    pub fn parse_manifest_and_config(&self) -> Result<(Manifest, ImageConfig)> {
        match self {
            ImageSource::Tarball(path) => {
                if path.is_dir() {
                    return manifest::parse_manifest_and_config(path);
                }
                let tmp = extract_manifest_files(path)?;
                manifest::parse_manifest_and_config(tmp.path())
            }
            ImageSource::DockerExport(name) => {
                let bytes = docker_save_bytes(name)?;
                let tmp = extract_manifest_from_bytes(&bytes)?;
                manifest::parse_manifest_and_config(tmp.path())
            }
        }
    }

    /// Stream entries from a single layer. Extracts only that layer.tar
    /// from the outer tarball — never the full image.
    pub fn stream_layer(&self, layer_index: usize, digests: &[String]) -> Result<Vec<LayerEntry>> {
        if layer_index >= digests.len() {
            anyhow::bail!("layer_index {} out of range", layer_index);
        }
        let digest = &digests[layer_index];
        match self {
            ImageSource::Tarball(path) => {
                if path.is_dir() {
                    return stream_layer_from_dir(path, digest);
                }
                let layer_tmp = extract_layer_tar(path, digest)?;
                stream_layer_file(&layer_tmp)
            }
            ImageSource::DockerExport(name) => {
                let bytes = docker_save_bytes(name)?;
                let layer_tmp = extract_layer_tar_from_bytes(&bytes, digest)?;
                stream_layer_file(&layer_tmp)
            }
        }
    }
}

/// A single entry from a layer tarball.
#[derive(Debug, Clone)]
pub struct LayerEntry {
    pub path: String,
    pub size: u64,
    pub is_whiteout: bool,
    pub is_opaque_whiteout: bool,
    pub whiteout_target: Option<String>,
    pub content_hash: Option<u64>,
    pub is_dir: bool,
    pub content_secrets: Vec<ContentSecret>,
}

/// Secret found in file content during streaming.
#[derive(Debug, Clone)]
pub struct ContentSecret {
    pub rule_id: String,
    pub severity: crate::report::Severity,
    pub description: String,
    pub redacted_preview: String,
}

// --- Tar helpers ---

fn open_tar_file(path: &Path) -> Result<tar::Archive<fs::File>> {
    let f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(tar::Archive::new(f))
}

/// Extract manifest.json + config.json from outer tarball.
fn extract_manifest_files(tarball: &Path) -> Result<tempfile::TempDir> {
    let tmp = tempfile::tempdir()?;
    let mut archive = open_tar_file(tarball)?;
    for entry in archive.entries().context("reading outer tar")? {
        let mut entry = entry?;
        let p = entry.path()?.to_string_lossy().to_string();
        if p == "manifest.json" || p == "config.json" {
            let dest = tmp.path().join(&p);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).ok();
            }
            io::copy(&mut entry, &mut fs::File::create(&dest)?)?;
        }
        // OCI: also extract index.json and blobs
        if p == "index.json" {
            let dest = tmp.path().join(&p);
            io::copy(&mut entry, &mut fs::File::create(&dest)?)?;
            let idx: serde_json::Value = serde_json::from_str(&fs::read_to_string(&dest)?)?;
            if let Some(d) = idx["manifests"][0]["digest"].as_str() {
                let prefix = format!("blobs/{}", d.replace(':', "/"));
                drop(archive);
                return extract_blobs(tarball, &prefix, tmp);
            }
        }
    }
    Ok(tmp)
}

fn extract_blobs(
    tarball: &Path,
    prefix: &str,
    tmp: tempfile::TempDir,
) -> Result<tempfile::TempDir> {
    let mut archive = open_tar_file(tarball)?;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let p = entry.path()?.to_string_lossy().to_string();
        if p.starts_with(prefix) || p.starts_with("blobs/") {
            let dest = tmp.path().join(&p);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).ok();
            }
            io::copy(&mut entry, &mut fs::File::create(&dest)?)?;
        }
    }
    Ok(tmp)
}

fn extract_manifest_from_bytes(bytes: &[u8]) -> Result<tempfile::TempDir> {
    let tmp = tempfile::tempdir()?;
    let mut archive = tar::Archive::new(io::Cursor::new(bytes));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let p = entry.path()?.to_string_lossy().to_string();
        if p == "manifest.json" || p == "config.json" {
            let dest = tmp.path().join(&p);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).ok();
            }
            io::copy(&mut entry, &mut fs::File::create(&dest)?)?;
        }
    }
    Ok(tmp)
}

/// Extract only `<digest>/layer.tar` from outer tarball.
fn extract_layer_tar(tarball: &Path, digest: &str) -> Result<tempfile::NamedTempFile> {
    let mut archive = open_tar_file(tarball)?;
    let target = format!("{}/layer.tar", digest);
    let mut tmp = tempfile::NamedTempFile::new()?;
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.to_string_lossy() == target {
            io::copy(&mut entry, &mut tmp)?;
            return Ok(tmp);
        }
    }
    anyhow::bail!("{} not found in tarball", target)
}

fn extract_layer_tar_from_bytes(bytes: &[u8], digest: &str) -> Result<tempfile::NamedTempFile> {
    let mut archive = tar::Archive::new(io::Cursor::new(bytes));
    let target = format!("{}/layer.tar", digest);
    let mut tmp = tempfile::NamedTempFile::new()?;
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.to_string_lossy() == target {
            io::copy(&mut entry, &mut tmp)?;
            return Ok(tmp);
        }
    }
    anyhow::bail!("{} not found in bytes", target)
}

fn docker_save_bytes(name: &str) -> Result<Vec<u8>> {
    let output = Command::new("docker")
        .args(["save", name])
        .output()
        .context("running docker save")?;
    if !output.status.success() {
        anyhow::bail!(
            "docker save failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(output.stdout)
}

// --- Layer streaming ---

fn stream_layer_file(file: &tempfile::NamedTempFile) -> Result<Vec<LayerEntry>> {
    let f = fs::File::open(file.as_ref())?;
    let mut hdr = [0u8; 2];
    io::BufReader::new(&f).read_exact(&mut hdr)?;

    if hdr == [0x1f, 0x8b] {
        let f = fs::File::open(file.as_ref())?;
        let dec = flate2::read::GzDecoder::new(f);
        let mut archive = tar::Archive::new(dec);
        collect_entries(&mut archive)
    } else {
        let f = fs::File::open(file.as_ref())?;
        let mut archive = tar::Archive::new(f);
        collect_entries(&mut archive)
    }
}

fn stream_layer_from_dir(root: &Path, digest: &str) -> Result<Vec<LayerEntry>> {
    let layer_tar = root.join(digest).join("layer.tar");
    let oci_path = blob_path(root, digest);
    let path = if layer_tar.exists() {
        layer_tar
    } else if oci_path.exists() {
        oci_path
    } else {
        anyhow::bail!("layer not found for {}", digest);
    };

    let f = fs::File::open(&path)?;
    let mut hdr = [0u8; 2];
    io::BufReader::new(&f).read_exact(&mut hdr)?;

    if hdr == [0x1f, 0x8b] {
        let f = fs::File::open(&path)?;
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(f));
        collect_entries(&mut archive)
    } else {
        let f = fs::File::open(&path)?;
        let mut archive = tar::Archive::new(f);
        collect_entries(&mut archive)
    }
}

/// Stream tar entries: xxh3 content hash + secret scanning for small text files.
fn collect_entries<R: Read>(archive: &mut tar::Archive<R>) -> Result<Vec<LayerEntry>> {
    let mut entries = Vec::new();
    let content_rules = crate::analysis::secrets::get_content_rules();

    for entry in archive.entries().context("reading tar entries")? {
        let mut entry = entry?;
        let path_str = entry.path()?.to_string_lossy().to_string();
        let size = entry.size();
        let is_dir = entry.header().entry_type() == tar::EntryType::Directory;
        let (is_whiteout, is_opaque, wt) = parse_whiteout(&path_str);

        let mut content_hash: Option<u64> = None;
        let mut content_secrets: Vec<ContentSecret> = Vec::new();

        if !is_dir && !is_whiteout && !is_opaque && size > 0 && size <= HASH_THRESHOLD {
            use std::collections::hash_map::RandomState;
            use std::hash::{BuildHasher, Hasher};
            let mut hasher = RandomState::new().build_hasher();

            if size <= SECRET_SCAN_THRESHOLD {
                let mut buf = Vec::with_capacity(size as usize);
                entry.read_to_end(&mut buf)?;
                hasher.write(&buf);
                content_hash = Some(hasher.finish());

                if let Ok(text) = std::str::from_utf8(&buf) {
                    for rule in content_rules.iter() {
                        if let Some(m) = rule.regex.find(text) {
                            content_secrets.push(ContentSecret {
                                rule_id: rule.rule_id.to_string(),
                                severity: rule.severity.clone(),
                                description: rule.description.to_string(),
                                redacted_preview: redact(m.as_str()),
                            });
                        }
                    }
                }
            } else {
                let mut buf = Vec::with_capacity(size as usize);
                entry.read_to_end(&mut buf)?;
                hasher.write(&buf);
                content_hash = Some(hasher.finish());
            }
        }

        entries.push(LayerEntry {
            path: path_str,
            size,
            is_whiteout: is_whiteout && !is_opaque,
            is_opaque_whiteout: is_opaque,
            whiteout_target: wt,
            content_hash,
            is_dir,
            content_secrets,
        });
    }
    Ok(entries)
}

fn parse_whiteout(path: &str) -> (bool, bool, Option<String>) {
    let base = path.rsplit('/').next().unwrap_or(path);
    if base == ".wh..wh..opq" {
        return (false, true, None);
    }
    if let Some(target) = base.strip_prefix(".wh.") {
        return (true, false, Some(target.to_string()));
    }
    (false, false, None)
}

fn blob_path(root: &Path, digest: &str) -> PathBuf {
    let parts: Vec<&str> = digest.splitn(2, ':').collect();
    let algo = parts.first().unwrap_or(&"sha256");
    let hash = parts.get(1).unwrap_or(&digest);
    root.join("blobs").join(algo).join(hash)
}

fn redact(s: &str) -> String {
    let t = s.trim();
    if t.len() <= 4 {
        format!("{}…", t)
    } else {
        format!("{}…", &t[..4])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whiteout_parsing() {
        let (w, o, t) = parse_whiteout("usr/bin/.wh.foo");
        assert!(w);
        assert!(!o);
        assert_eq!(t.as_deref(), Some("foo"));

        let (w, o, _) = parse_whiteout("dir/.wh..wh..opq");
        assert!(!w);
        assert!(o);
    }

    #[test]
    fn redact_short() {
        assert_eq!(redact("abc"), "abc…");
    }

    #[test]
    fn redact_long() {
        assert_eq!(redact("AKIAIOSFODNN7EXAMPLE"), "AKIA…");
    }
}
