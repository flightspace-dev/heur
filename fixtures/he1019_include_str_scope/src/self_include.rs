// Regression shape: a module includes its own source via `include_str!` as
// data; ownership filtering must retain the module's own finding.
pub fn source_len() -> usize {
    let source = include_str!("self_include.rs");
    source.len()
}
