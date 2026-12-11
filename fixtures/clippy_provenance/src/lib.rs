// No guard crosses an await: an enabled await_holding_lock must measure zero.
pub fn answer() -> u8 {
    42
}
