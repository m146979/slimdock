//! Virtual filesystem tree built by replaying layers in order.
//!
//! Tracks which layers added, modified, or deleted each path.

use std::collections::BTreeMap;

use crate::image::source::LayerEntry;

/// A file/directory in the virtual filesystem.
#[derive(Debug, Clone)]
pub struct FsNode {
    /// Absolute path.
    pub path: String,
    /// Size in bytes (0 for dirs).
    pub size: u64,
    /// Layer index that last modified this node.
    pub last_layer: usize,
    /// All layers that touched this node (ordered).
    pub history: Vec<usize>,
    /// Content hash for duplicate detection.
    pub content_hash: Option<u64>,
    /// True if this path was deleted (whiteouted) by a later layer.
    pub deleted: bool,
    /// Layer that deleted this path (if any).
    pub deleted_by_layer: Option<usize>,
    /// True if directory.
    pub is_dir: bool,
    /// Content-based secret findings from layer streaming.
    pub content_secrets: Vec<crate::image::source::ContentSecret>,
}

/// Virtual filesystem built from layered image entries.
#[derive(Debug, Clone, Default)]
pub struct FsTree {
    /// All nodes keyed by absolute path.
    pub nodes: BTreeMap<String, FsNode>,
}

impl FsTree {
    /// Replay a single layer into the tree.
    pub fn apply_layer(&mut self, layer_idx: usize, entries: &[LayerEntry]) {
        for entry in entries {
            if entry.is_opaque_whiteout {
                // Opaque whiteout: delete everything in the parent directory
                let parent = entry
                    .path
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_default();
                let prefix = if parent.is_empty() {
                    String::new()
                } else {
                    format!("{}/", parent)
                };
                let to_remove: Vec<String> = self
                    .nodes
                    .keys()
                    .filter(|k| k.starts_with(&prefix) && *k != &parent)
                    .cloned()
                    .collect();
                for path in to_remove {
                    if let Some(node) = self.nodes.get_mut(&path) {
                        node.deleted = true;
                        node.deleted_by_layer = Some(layer_idx);
                    }
                }
                continue;
            }

            if entry.is_whiteout {
                // Whiteout: mark target as deleted
                if let Some(target) = &entry.whiteout_target {
                    let parent = entry.path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                    let full_path = if parent.is_empty() {
                        target.clone()
                    } else {
                        format!("{}/{}", parent, target)
                    };
                    if let Some(node) = self.nodes.get_mut(&full_path) {
                        node.deleted = true;
                        node.deleted_by_layer = Some(layer_idx);
                    } else {
                        // File was added in an earlier layer we don't track, still mark
                        self.nodes.insert(
                            full_path.clone(),
                            FsNode {
                                path: full_path,
                                size: 0,
                                last_layer: layer_idx,
                                history: vec![layer_idx],
                                content_hash: None,
                                deleted: true,
                                deleted_by_layer: Some(layer_idx),
                                is_dir: false,
                                content_secrets: Vec::new(),
                            },
                        );
                    }
                }
                continue;
            }

            // Normal file/dir addition or modification
            let path = entry.path.trim_start_matches('/').to_string();
            if path.is_empty() {
                continue;
            }

            if entry.is_dir {
                if let Some(node) = self.nodes.get_mut(&path) {
                    node.last_layer = layer_idx;
                    node.history.push(layer_idx);
                } else {
                    self.nodes.insert(
                        path.clone(),
                        FsNode {
                            path: path.clone(),
                            size: 0,
                            last_layer: layer_idx,
                            history: vec![layer_idx],
                            content_hash: None,
                            deleted: false,
                            deleted_by_layer: None,
                            is_dir: true,
                            content_secrets: Vec::new(),
                        },
                    );
                }
            } else {
                // Regular file — may overwrite previous
                if let Some(node) = self.nodes.get_mut(&path) {
                    node.size = entry.size;
                    node.content_hash = entry.content_hash;
                    node.content_secrets = entry.content_secrets.clone();
                    node.last_layer = layer_idx;
                    node.history.push(layer_idx);
                    // If it was previously deleted, un-delete it
                    node.deleted = false;
                    node.deleted_by_layer = None;
                } else {
                    self.nodes.insert(
                        path.clone(),
                        FsNode {
                            path: path.clone(),
                            size: entry.size,
                            last_layer: layer_idx,
                            history: vec![layer_idx],
                            content_hash: entry.content_hash,
                            deleted: false,
                            deleted_by_layer: None,
                            is_dir: false,
                            content_secrets: Vec::new(),
                        },
                    );
                }
            }
        }
    }

    /// Get all active (non-deleted) regular files.
    pub fn active_files(&self) -> Vec<&FsNode> {
        self.nodes
            .values()
            .filter(|n| !n.deleted && !n.is_dir)
            .collect()
    }

    /// Collect all content-based secret findings across all nodes.
    pub fn all_content_secrets(&self) -> Vec<(&str, &crate::image::source::ContentSecret)> {
        let mut out = Vec::new();
        for node in self.nodes.values() {
            for secret in &node.content_secrets {
                out.push((node.path.as_str(), secret));
            }
        }
        out
    }

    /// Get all deleted files.
    pub fn deleted_files(&self) -> Vec<&FsNode> {
        self.nodes
            .values()
            .filter(|n| n.deleted && !n.is_dir)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, size: u64, hash: Option<u64>) -> LayerEntry {
        LayerEntry {
            path: path.to_string(),
            size,
            is_whiteout: false,
            is_opaque_whiteout: false,
            whiteout_target: None,
            content_hash: hash,
            is_dir: false,
            content_secrets: Vec::new(),
        }
    }

    fn whiteout(parent: &str, target: &str) -> LayerEntry {
        LayerEntry {
            path: format!("{}/.wh.{}", parent, target),
            size: 0,
            is_whiteout: true,
            is_opaque_whiteout: false,
            whiteout_target: Some(target.to_string()),
            content_hash: None,
            is_dir: false,
            content_secrets: Vec::new(),
        }
    }

    #[test]
    fn basic_add_and_overwrite() {
        let mut tree = FsTree::default();
        tree.apply_layer(0, &[entry("a.txt", 100, Some(1))]);
        tree.apply_layer(1, &[entry("a.txt", 200, Some(2))]);

        let node = tree.nodes.get("a.txt").unwrap();
        assert_eq!(node.size, 200);
        assert_eq!(node.last_layer, 1);
        assert_eq!(node.history, vec![0, 1]);
    }

    #[test]
    fn whiteout_deletion() {
        let mut tree = FsTree::default();
        tree.apply_layer(0, &[entry("secret.txt", 50, Some(1))]);
        tree.apply_layer(1, &[whiteout("", "secret.txt")]);

        let node = tree.nodes.get("secret.txt").unwrap();
        assert!(node.deleted);
        assert_eq!(node.deleted_by_layer, Some(1));
    }

    #[test]
    fn opaque_whiteout() {
        let mut tree = FsTree::default();
        tree.apply_layer(
            0,
            &[
                entry("dir/a.txt", 10, Some(1)),
                entry("dir/b.txt", 20, Some(2)),
            ],
        );
        // Opaque whiteout in dir/
        tree.apply_layer(
            1,
            &[LayerEntry {
                path: "dir/.wh..wh..opq".into(),
                size: 0,
                is_whiteout: false,
                is_opaque_whiteout: true,
                whiteout_target: None,
                content_hash: None,
                is_dir: false,
                content_secrets: Vec::new(),
            }],
        );

        let a = tree.nodes.get("dir/a.txt").unwrap();
        assert!(a.deleted);
        let b = tree.nodes.get("dir/b.txt").unwrap();
        assert!(b.deleted);
    }
}
