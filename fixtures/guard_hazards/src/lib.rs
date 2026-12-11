use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

struct NoopFuture;

impl Future for NoopFuture {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(())
    }
}

pub async fn holding_mutex_guard() {
    let m = Mutex::new(1);
    let guard = m.lock().unwrap();
    NoopFuture.await;
    drop(guard);
}

pub async fn holding_refcell_ref() {
    let cell = RefCell::new(1);
    let guard = cell.borrow();
    NoopFuture.await;
    drop(guard);
}

#[allow(clippy::await_holding_lock)]
pub async fn allowed_holding_mutex_guard() {
    let m = Mutex::new(1);
    let guard = m.lock().unwrap();
    NoopFuture.await;
    drop(guard);
}

pub fn has_needless_return() -> i32 {
    return 42;
}
