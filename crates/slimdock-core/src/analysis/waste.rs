//! Waste detection: deleted files, overwritten files, duplicates, known junk.

use std::collections::HashMap;

use crate::fs_tree::{FsNode, FsTree};
use crate::report::{WasteByCause, WasteFinding, WasteReport};

/// Known junk patterns: (path substring, description).
/// Paths in FsTree are stored without leading `/`, so patterns match accordingly.
const JUNK_PATTERNS: &[(&str, &str)] = &[
    ("var/cache/apt/", "apt cache"),
    ("var/lib/apt/lists/", "apt lists"),
    ("root/.cache/", "user cache"),
    ("root/.npm/", "npm cache"),
    ("root/.pip/", "pip cache"),
    ("tmp/", "temp files"),
    (".git/", "git repository"),
    ("__pycache__/", "Python bytecode cache"),
    (".DS_Store", "macOS metadata"),
    ("Thumbs.db", "Windows thumbnail cache"),
    (".pyc", "Python compiled bytecode"),
    ("usr/share/doc/", "documentation"),
    ("usr/share/man/", "man pages"),
];

/// Detect wasted space in an image.
pub fn detect_waste(tree: &FsTree, _layers: &[crate::image::Layer]) -> WasteReport {
    let mut findings: Vec<WasteFinding> = Vec::new();
    let mut total_waste: u64 = 0;

    // 1. Deleted files (whiteout in later layer)
    for node in tree.deleted_files() {
        let wasted = estimate_wasted_size(node, tree);
        findings.push(WasteFinding {
            path: node.path.clone(),
            size: wasted,
            cause: "deleted-by-whiteout".into(),
            description: format!(
                "file deleted in layer {} but {} bytes carried through earlier layers",
                node.deleted_by_layer.unwrap_or(0),
                wasted
            ),
            layers: node.history.clone(),
        });
        total_waste += wasted;
    }

    // 2. Overwritten files
    for node in tree.nodes.values() {
        if node.deleted || node.is_dir || node.history.len() < 2 {
            continue;
        }
        // Sum size of earlier copies that were overwritten
        let overwritten_bytes = (node.history.len() - 1) as u64 * node.size;
        if overwritten_bytes > 0 {
            findings.push(WasteFinding {
                path: node.path.clone(),
                size: overwritten_bytes,
                cause: "overwritten".into(),
                description: format!(
                    "overwritten {} times, {} bytes wasted",
                    node.history.len() - 1,
                    overwritten_bytes
                ),
                layers: node.history.clone(),
            });
            total_waste += overwritten_bytes;
        }
    }

    // 3. Duplicates (same content hash)
    let mut hash_map: HashMap<u64, Vec<&FsNode>> = HashMap::new();
    for node in tree.active_files() {
        if let Some(h) = node.content_hash {
            hash_map.entry(h).or_default().push(node);
        }
    }
    for (hash, nodes) in &hash_map {
        if nodes.len() < 2 {
            continue;
        }
        // First occurrence is "original", rest are duplicates
        let dup_size = nodes[1..].iter().map(|n| n.size).sum::<u64>();
        if dup_size > 0 {
            findings.push(WasteFinding {
                path: format!("({} duplicates, hash={:#018x})", nodes.len(), hash),
                size: dup_size,
                cause: "duplicate-content".into(),
                description: format!(
                    "{} files with identical content, {} bytes duplicated",
                    nodes.len(),
                    dup_size
                ),
                layers: vec![],
            });
            total_waste += dup_size;
        }
    }

    // 4. Known junk
    for node in tree.active_files() {
        for (pattern, desc) in JUNK_PATTERNS {
            if node.path.contains(pattern) {
                findings.push(WasteFinding {
                    path: node.path.clone(),
                    size: node.size,
                    cause: "junk-pattern".into(),
                    description: format!("{}: {}", desc, node.path),
                    layers: node.history.clone(),
                });
                total_waste += node.size;
                break;
            }
        }
    }

    // Group by cause
    let mut by_cause: HashMap<String, Vec<WasteFinding>> = HashMap::new();
    for f in findings {
        by_cause.entry(f.cause.clone()).or_default().push(f);
    }

    let groups: Vec<WasteByCause> = by_cause
        .into_iter()
        .map(|(cause, items)| {
            let group_waste: u64 = items.iter().map(|f| f.size).sum();
            WasteByCause {
                cause,
                total_size: group_waste,
                findings: items,
            }
        })
        .collect();

    WasteReport {
        total_waste,
        groups,
    }
}

/// For a deleted file, estimate how many bytes were wasted.
/// The size in the layer that created it, counted only if not already counted
/// by another finding (simplified: just use the node's size).
fn estimate_wasted_size(node: &FsNode, _tree: &FsTree) -> u64 {
    node.size
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_tree::FsTree;
    use crate::image::source::LayerEntry;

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

    #[test]
    fn detects_deleted_files() {
        let mut tree = FsTree::default();
        tree.apply_layer(0, &[entry("secret.key", 1000, Some(42))]);
        tree.apply_layer(
            1,
            &[LayerEntry {
                path: ".wh.secret.key".into(),
                size: 0,
                is_whiteout: true,
                is_opaque_whiteout: false,
                whiteout_target: Some("secret.key".into()),
                content_hash: None,
                is_dir: false,
                content_secrets: Vec::new(),
            }],
        );

        let layers = vec![
            crate::image::Layer {
                index: 0,
                digest: "a".into(),
                size: 1000,
                created_by: "".into(),
            },
            crate::image::Layer {
                index: 1,
                digest: "b".into(),
                size: 0,
                created_by: "".into(),
            },
        ];

        let report = detect_waste(&tree, &layers);
        assert!(report.total_waste >= 1000);
        assert!(report
            .groups
            .iter()
            .any(|g| g.cause == "deleted-by-whiteout"));
    }

    #[test]
    fn detects_junk_patterns() {
        let mut tree = FsTree::default();
        tree.apply_layer(
            0,
            &[
                entry("/var/cache/apt/pkg.deb", 5000, None),
                entry("/usr/bin/curl", 100, None),
            ],
        );

        let layers = vec![crate::image::Layer {
            index: 0,
            digest: "a".into(),
            size: 5100,
            created_by: "".into(),
        }];

        let report = detect_waste(&tree, &layers);
        assert!(report.total_waste >= 5000);
        assert!(report.groups.iter().any(|g| g.cause == "junk-pattern"));
    }
}
