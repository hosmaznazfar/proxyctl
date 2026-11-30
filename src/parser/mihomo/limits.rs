//! Resource bounds for untrusted Mihomo YAML input.
pub(super) const MAX_YAML_INPUT_BYTES: usize = 2 * 1024 * 1024;
pub(super) const MAX_PROXY_ENTRIES: usize = 10_000;
pub(super) const MAX_EXPANDED_YAML_NODES: usize = 100_000;
pub(super) const MAX_YAML_DEPTH: usize = 64;
