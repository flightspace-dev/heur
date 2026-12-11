#![allow(unused)]

pub fn transfer(from_account: u64, to_account: u64, cents: u64) {}
pub fn assign(user_id: u64, order_id: u64) {}
pub fn point(x: u64, y: u64) {}
pub fn size(width: u64, height: u64) {}
pub fn range(start: usize, end: usize) {}
pub fn interrupted(first_id: u64, (_x, _y): (u64, u64), second_id: u64) {}
pub extern "C" fn abi(from_account: u64, to_account: u64) {}

pub trait TransferService {
    fn trait_transfer(&self, from_account: u64, to_account: u64);
    fn trait_default(&self, old_balance: u64, new_balance: u64) {}
}

pub fn qualified_string(from_account: std::string::String, to_account: std::string::String) {}
pub fn qualified_core(from_account: core::primitive::u64, to_account: core::primitive::u64) {}
pub fn qualified_absolute(
    from_account: ::std::primitive::usize,
    to_account: ::std::primitive::usize,
) {
}
pub fn qualified_str(from_account: &std::primitive::str, to_account: &std::primitive::str) {}

#[cfg(any())]
mod inactive_attribute_examples {
    #[tokio::test]
    fn async_test(from_account: u64, to_account: u64) {}
    #[rstest]
    fn parameterized_test(from_account: u64, to_account: u64) {}
    #[test_case(1)]
    fn case_test(from_account: u64, to_account: u64) {}
}

#[cfg(test)]
mod tests {
    fn cfg_test_module(from_account: u64, to_account: u64) {}
}

pub struct Handler;
impl TransferService for Handler {
    fn trait_transfer(&self, from_account: u64, to_account: u64) {}
    fn trait_default(&self, old_balance: u64, new_balance: u64) {}
}
impl foreign_trait::ForeignTrait for Handler {
    fn apply(from_account: u64, to_account: u64) {}
}

extern "C" {
    pub fn external(from_account: u64, to_account: u64);
}

#[test]
fn test_transfer(from_account: u64, to_account: u64) {}

#[cfg(test)]
fn standalone_test_helper(from_account: u64, to_account: u64) {}
