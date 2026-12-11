mod self_include;
mod windows;

pub fn first() -> usize {
    1
}

pub fn second() -> usize {
    self_include::source_len()
}
