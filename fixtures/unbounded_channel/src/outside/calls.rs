#[macro_export]
macro_rules! outside_channel {
    () => {
        std::sync::mpsc::channel::<u8>()
    };
}

pub fn constructors() {
    let _ = tokio::sync::mpsc::unbounded_channel::<u8>();
    let _ = std::sync::mpsc::channel::<u8>();
    let _ = crossbeam_channel::unbounded::<u8>();
    let _ = futures::channel::mpsc::unbounded::<u8>();
    let _ = flume::unbounded::<u8>();
    let _ = crate::configured_channel!();
}
