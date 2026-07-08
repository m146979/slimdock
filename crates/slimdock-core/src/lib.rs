//! slimdock-core: Docker image analysis library.
//!
//! All analysis logic lives here. No CLI, no printing — just typed [`Report`] structs.

pub mod analysis;
pub mod dockerfile;
pub mod fs_tree;
pub mod image;
pub mod report;
