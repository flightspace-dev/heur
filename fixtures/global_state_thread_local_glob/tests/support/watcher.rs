use super::*;

#[test]
fn watcher() {
    app::TEST_RELOAD_CALLS.with(|calls| calls.set(0));
    app::TEST_RELOAD_TIMINGS.with(|timings| timings.borrow_mut().clear());
    assert_eq!(app::TEST_RELOAD_CALLS.with(|calls| calls.get()), 0);
    assert_eq!(app::TEST_RELOAD_TIMINGS.with(|timings| timings.borrow().len()), 0);
    app::App.reload();
}
