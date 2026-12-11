#[macro_export]
macro_rules! configured_channel {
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
    let _ = tokio::sync::mpsc::channel::<u8>(8);
    let _ = std::sync::mpsc::sync_channel::<u8>(8);
    let _ = crate::outside_channel!();
}

#[allow(unused_variables)]
pub fn receiver_patterns() {
    // _rx used through a macro -> fires
    let (_tx, _rx) = std::sync::mpsc::channel::<u8>();
    let _ = println!("{:?}", _rx.recv());

    // rx never read -> silent
    let (_tx, rx) = std::sync::mpsc::channel::<u8>();

    // rx only drop(rx)'d -> silent
    let (_tx, rx) = std::sync::mpsc::channel::<u8>();
    drop(rx);

    // rx passed to a function -> fires
    let (_tx, rx) = std::sync::mpsc::channel::<u8>();
    consume_rx(rx);

    // _ -> silent
    let (_tx, _) = std::sync::mpsc::channel::<u8>();

    // (tx, _rx) whose tx is used -> still silent
    let (tx, _rx) = std::sync::mpsc::channel::<u8>();
    let _ = tx.send(42);
}

fn consume_rx<T>(_r: T) {}
