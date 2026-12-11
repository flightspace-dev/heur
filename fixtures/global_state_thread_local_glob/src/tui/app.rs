#[cfg(test)]
thread_local! {
    pub(super) static TEST_RELOAD_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static TEST_RELOAD_TIMINGS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(super) struct App;

impl App {
    pub(super) fn reload(&self) {
        #[cfg(test)]
        TEST_RELOAD_CALLS.with(|calls| calls.set(calls.get() + 1));
        #[cfg(test)]
        TEST_RELOAD_TIMINGS.with(|timings| timings.borrow_mut().push(1));
    }
}
