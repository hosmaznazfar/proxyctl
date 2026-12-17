//! Managed core catalog, paths, adapters, and installation.
pub mod adapters;
pub mod archive;
mod catalog;
pub mod installer;
pub(crate) mod install_record;
mod paths;
pub mod releases;

pub use catalog::CoreId;
pub use paths::{
    core_binary_path, core_install_directory, managed_cores_directory, managed_cores_path,
};
