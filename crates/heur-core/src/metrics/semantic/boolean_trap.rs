//! Resolved workspace calls with undocumented literal boolean arguments.
//! Observations only: these never enter the finding list, weighted risk or gate.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BooleanTrap {
    pub path: String,
    pub line: u32,
    pub column: u32,
    pub callee: String,
    pub parameter: String,
    /// Zero-based parameter index, excluding the method receiver.
    pub argument_index: usize,
    pub value: bool,
}
