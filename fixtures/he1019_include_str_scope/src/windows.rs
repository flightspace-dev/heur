// No real corpus site: this is the minimal non-degenerate regression shape.
// The module is loaded unconditionally, but every item is cfg-eliminated on
// macOS, so this file reaches the source map without owning local HIR.
#[cfg(windows)]
pub fn first_windows_only_item() {}

#[cfg(windows)]
pub fn second_windows_only_item() {}

#[cfg(windows)]
pub fn third_windows_only_item() {}

#[cfg(windows)]
pub fn fourth_windows_only_item() {}
