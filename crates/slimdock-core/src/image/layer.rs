//! Layer model: digest, size, Dockerfile command.

/// A single layer in a container image.
#[derive(Debug, Clone)]
pub struct Layer {
    /// 0-based position in the layer stack.
    pub index: usize,
    /// Content-addressable digest (e.g. `sha256:abc...`).
    pub digest: String,
    /// Compressed size in bytes.
    pub size: u64,
    /// Dockerfile `created_by` command that produced this layer.
    pub created_by: String,
}
