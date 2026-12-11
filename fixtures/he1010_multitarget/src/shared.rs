pub fn shared_shape() -> usize {
    [1usize, 2, 3].into_iter().map(|n| n + 1).filter(|n| *n > 0).sum()
}
