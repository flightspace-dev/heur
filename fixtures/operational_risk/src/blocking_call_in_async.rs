//! Blocking calls inside and outside async execution.
use std::{fs, thread, time::Duration};

pub async fn fs_read() {
    let _ = fs::read("/dev/null");
}

pub async fn offloaded() {
    let _ = tokio::task::spawn_blocking(move || fs::read("/dev/null")).await;
}

pub async fn inline_closure() {
    let f = || thread::sleep(Duration::from_millis(1));
    f();
}

fn sleep(_: Duration) {}
pub async fn unrelated_name() {
    sleep(Duration::from_millis(1));
}

pub async fn async_block() {
    let _ = async { fs::metadata("/dev/null") }.await;
}

pub async fn std_offloads() {
    let _ = std::thread::spawn(|| fs::read("/dev/null")).join();
    tokio::task::block_in_place(|| {
        let _ = fs::read("/dev/null");
    });
}

pub async fn more_std_calls() {
    use std::io::Read;
    let _ = std::fs::File::open("/dev/null");
    let mut file = std::fs::File::open("/dev/null").unwrap();
    let mut buf = [0u8; 1];
    let _ = file.read(&mut buf);
    let _ = std::io::Read::read(&mut file, &mut buf);
    let (_tx, rx) = std::sync::mpsc::channel::<u8>();
    let _ = rx.recv();
    let _ = std::process::Command::new("true").status();
    let _ = std::process::Command::new("true").output();
    let _ = std::net::TcpStream::connect("127.0.0.1:1");
}

pub async fn tokio_fs_is_async() {
    let _ = tokio::fs::read("/dev/null").await;
}

fn custom_blocking() {}
pub async fn configured_call() {
    custom_blocking();
}

pub async fn accept_and_wait() {
    if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") {
        let _ = listener.accept();
    }
    if let Ok(mut child) = std::process::Command::new("true").spawn() {
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    #[allow(dead_code)]
    pub async fn ignored_test_code() {
        let _ = std::fs::read("/dev/null");
    }
}

pub async fn stdin_calls() {
    use std::io::{BufRead, Read};
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    let _ = std::io::stdin().read_to_string(&mut line);
    let _ = std::io::stdin().lock().lines();
}

pub async fn other_readers_are_not_stdin() {
    use std::io::{BufRead, Read};
    let mut line = String::new();
    let _ = std::io::Cursor::new(b"data").read_to_string(&mut line);
    let _ = std::io::Cursor::new(b"data").lines();
}
