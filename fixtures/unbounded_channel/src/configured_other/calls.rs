pub fn sibling_must_not_match() {
    let _ = std::sync::mpsc::channel::<u8>();
}
