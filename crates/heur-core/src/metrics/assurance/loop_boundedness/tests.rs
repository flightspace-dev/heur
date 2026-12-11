use super::*;

#[test]
fn test_bounded_for_range_and_take() {
    let code = r#"
        fn process() {
            for i in 0..10 {
                let _ = i;
            }
            for x in (0..).take(5) {
                let _ = x;
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 2);
    assert_eq!(metrics.bounded_loops, 2);
    assert_eq!(metrics.unbounded_loops, 0);
    assert_eq!(metrics.mean_lbrir, 0.0);
}

#[test]
fn test_unbounded_for_range() {
    let code = r#"
        fn infinite_stream() {
            for i in 0.. {
                println!("{}", i);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    assert_eq!(metrics.unbounded_loops, 1);
    // Formula: weight 2.0 / (1 + 1) = 1.0
    assert_eq!(metrics.mean_lbrir, 1.0);
    assert_eq!(
        metrics.findings[0].classification,
        LoopClassification::UnboundedRange
    );
}

#[test]
fn test_counter_bounded_while() {
    let code = r#"
        fn counter_loop() {
            let mut i = 0;
            while i < 100 {
                i += 1;
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    assert_eq!(metrics.bounded_loops, 1);
    assert_eq!(
        metrics.findings[0].classification,
        LoopClassification::CounterBoundedWhile
    );
    // Weight 0.5 / (1 + 1) = 0.25
    assert_eq!(metrics.mean_lbrir, 0.25);
}

#[test]
fn test_dynamic_unbounded_while() {
    let code = r#"
        fn poll_status(conn: &mut Connection) {
            while conn.has_data() {
                conn.read();
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    assert_eq!(metrics.unbounded_loops, 1);
    assert_eq!(
        metrics.findings[0].classification,
        LoopClassification::DynamicConditionWhile
    );
    // Weight 1.5 / (1 + 1) = 0.75
    assert_eq!(metrics.mean_lbrir, 0.75);
}

#[test]
fn test_stream_channel_while() {
    let code = r#"
        async fn worker(mut rx: Receiver) {
            while let Some(msg) = rx.recv().await {
                handle(msg);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    assert_eq!(
        metrics.findings[0].classification,
        LoopClassification::StreamOrChannelWhile
    );
    // Weight 1.0 / (1 + 1) = 0.50
    assert_eq!(metrics.mean_lbrir, 0.50);
}

#[test]
fn test_bare_loop_hazardous_vs_break() {
    let code = r#"
        fn dangerous() {
            loop {
                do_work();
            }
        }

        fn safe_break() {
            let mut count = 0;
            loop {
                count += 1;
                if count >= 10 {
                    break;
                }
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 2);
    let dangerous = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "dangerous")
        .unwrap();
    assert_eq!(
        dangerous.classification,
        LoopClassification::HazardousUnboundedLoop
    );
    assert_eq!(dangerous.weight, 2.5);

    let safe = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "safe_break")
        .unwrap();
    assert_eq!(safe.classification, LoopClassification::BreakBoundedLoop);
    assert_eq!(safe.weight, 1.0);
}

#[test]
fn test_daemon_attribute_exemption() {
    let code = r#"
        #[heur::daemon]
        fn background_service() {
            loop {
                poll();
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    assert_eq!(metrics.bounded_loops, 1);
    assert_eq!(
        metrics.findings[0].classification,
        LoopClassification::DaemonExempt
    );
    assert_eq!(metrics.findings[0].weight, 0.0);
}

#[test]
fn test_loop_search_slice_returns_bounded() {
    let code = r#"
        fn find_item(slice: &[i32], target: i32) -> Option<usize> {
            let mut i = 0;
            loop {
                if i >= slice.len() {
                    return None;
                }
                if slice[i] == target {
                    return Some(i);
                }
                i += 1;
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    let finding = &metrics.findings[0];
    assert_eq!(finding.classification, LoopClassification::BreakBoundedLoop);
    assert_ne!(
        finding.classification,
        LoopClassification::HazardousUnboundedLoop
    );
    assert_eq!(finding.weight, 1.0);
}

#[test]
fn test_chained_infinite_iterator_unbounded() {
    let code = r#"
        fn process() {
            for x in (0..).map(|x| x * 2).filter(|x| x % 3 == 0) {
                println!("{}", x);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    assert_eq!(metrics.unbounded_loops, 1);
    let finding = &metrics.findings[0];
    assert!(!finding.classification.is_bounded());
    assert_eq!(finding.classification, LoopClassification::UnboundedRange);
    assert_eq!(finding.weight, 2.0);
}

#[test]
fn test_chained_infinite_iterator_with_take() {
    let code = r#"
        fn process() {
            for x in (0..).map(|x| x * 2).filter(|x| x % 3 == 0).take(10) {
                println!("{}", x);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    assert_eq!(metrics.bounded_loops, 1);
    assert_eq!(metrics.unbounded_loops, 0);
    let finding = &metrics.findings[0];
    assert_eq!(
        finding.classification,
        LoopClassification::BoundedTakeOrAdapter
    );
    assert_eq!(finding.weight, 0.0);
}

#[test]
fn test_bare_loop_exit_via_try_and_divergence_macros() {
    let code = r#"
        fn process_events(channel: &mut Channel) -> Result<(), Error> {
            loop {
                let event = channel.recv()?;
                if event.is_fatal() {
                    panic!("fatal error encountered");
                }
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_loops, 1);
    let finding = &metrics.findings[0];
    assert_ne!(
        finding.classification,
        LoopClassification::HazardousUnboundedLoop
    );
}

/// Regression test (`[[HE1097]]`): compound index-bounded `while` loops (`i < len && cond`)
/// with monotonic positive step (`i += 1`, `i += step`) must be classified as bounded
/// (`CounterBoundedWhile`), while a loop with no progress or wrong direction MUST still fire.
/// Fails if compound conjunction splitting or monotonic progress checks are removed.
#[test]
fn test_compound_index_bounds_and_no_progress_negative_control() {
    let code = r#"
        fn scan_line(bytes: &[u8], step: usize) {
            let mut i = 0;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            let mut j = 0;
            while j + 1 < bytes.len() && bytes[j] != 0 {
                j += step;
            }
        }

        fn stuck_loop(len: usize) {
            let i = 0;
            while i < len {
                do_work(i);
            }
        }

        fn wrong_direction_loop(len: usize) {
            let mut i = len;
            while i < len {
                i -= 1;
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let scan: Vec<_> = metrics
        .findings
        .iter()
        .filter(|f| f.fn_name == "scan_line")
        .collect();
    assert_eq!(scan.len(), 2);
    for f in scan {
        assert!(f.classification.is_bounded(), "expected bounded: {f:?}");
        assert_eq!(f.classification, LoopClassification::CounterBoundedWhile);
    }

    let stuck = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "stuck_loop")
        .unwrap();
    assert!(!stuck.classification.is_bounded());
    assert_eq!(
        stuck.classification,
        LoopClassification::DynamicConditionWhile
    );

    let wrong_dir = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "wrong_direction_loop")
        .unwrap();
    assert!(!wrong_dir.classification.is_bounded());
    assert_eq!(
        wrong_dir.classification,
        LoopClassification::DynamicConditionWhile
    );
}

/// Regression test (`[[HE1097]]`): finite collection shrinking (`vec.pop()`, `queue.pop_front()`,
/// `map.remove(...)`, `set.pop_first()`) without refilling the collection must be classified as
/// bounded (`CollectionShrinkingWhile`), while a loop that refills the same collection MUST
/// remain flagged as unbounded. Fails if collection-shrinking detection or refill guard is removed.
#[test]
fn test_finite_collection_shrinking_and_refill_guard() {
    let code = r#"
        fn drain_collections(
            vec: &mut Vec<u32>,
            queue: &mut VecDeque<u32>,
            map: &mut BTreeMap<u32, u32>,
            set: &mut BTreeSet<u32>,
            key: u32,
        ) {
            while let Some(x) = vec.pop() {
                process(x);
            }
            while let Some(x) = queue.pop_front() {
                process(x);
            }
            while let Some(v) = map.remove(&key) {
                process(v);
            }
            while let Some(x) = set.pop_first() {
                process(x);
            }
        }

        fn refilling_bfs(queue: &mut VecDeque<u32>) {
            while let Some(node) = queue.pop_front() {
                queue.push_back(node + 1);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let drains: Vec<_> = metrics
        .findings
        .iter()
        .filter(|f| f.fn_name == "drain_collections")
        .collect();
    assert_eq!(drains.len(), 4);
    for f in drains {
        assert!(f.classification.is_bounded(), "expected bounded: {f:?}");
        assert_eq!(
            f.classification,
            LoopClassification::CollectionShrinkingWhile
        );
    }

    let bfs = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "refilling_bfs")
        .unwrap();
    assert!(
        !bfs.classification.is_bounded(),
        "refilling queue loop must remain unbounded: {bfs:?}"
    );
    assert_eq!(
        bfs.classification,
        LoopClassification::DynamicConditionWhile
    );
}

/// Regression test (`[[HE1097]]`): synchronous finite iterator/cursor/serde visitor drains
/// (`rows.next()?`, `map.next_key()?`, `seq.next_element()?`, `map.next_entry()?`) must be
/// classified as bounded (`IteratorDrainWhile`), while uncapped channel/async-stream drains
/// (`rx.try_recv()`, `stream.next().await`) MUST STILL fire as `StreamOrChannelWhile`.
#[test]
fn test_finite_iterator_drains_preserve_uncapped_channel_and_async_stream_findings() {
    let code = r#"
        fn drain_finite<S, M>(
            rows: &mut Rows,
            seq: &mut S,
            map: &mut M,
        ) -> Result<(), Error> {
            while let Some(row) = rows.next()? {
                consume(row);
            }
            while let Some(k) = map.next_key()? {
                consume(k);
            }
            while let Some(elem) = seq.next_element()? {
                consume(elem);
            }
            while let Some((k, v)) = map.next_entry()? {
                consume(k);
                consume(v);
            }
            Ok(())
        }

        fn uncapped_channel_drain(rx: &Receiver<u32>) {
            while let Ok(msg) = rx.try_recv() {
                handle(msg);
            }
        }

        async fn uncapped_async_stream(stream: &mut MyStream) {
            while let Some(item) = stream.next().await {
                handle(item);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let finite: Vec<_> = metrics
        .findings
        .iter()
        .filter(|f| f.fn_name == "drain_finite")
        .collect();
    assert_eq!(finite.len(), 4);
    for f in finite {
        assert!(f.classification.is_bounded(), "expected bounded: {f:?}");
        assert_eq!(f.classification, LoopClassification::IteratorDrainWhile);
    }

    let chan = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "uncapped_channel_drain")
        .unwrap();
    assert!(!chan.classification.is_bounded());
    assert_eq!(
        chan.classification,
        LoopClassification::StreamOrChannelWhile
    );

    let stream = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "uncapped_async_stream")
        .unwrap();
    assert!(!stream.classification.is_bounded());
    assert_eq!(
        stream.classification,
        LoopClassification::StreamOrChannelWhile
    );
}

/// Regression test (`[[HE1097]]`): `checked_add(1)` / `saturating_add(1)` monotonic counter
/// loops and explicit deadline/timeout loops (`Instant::now() < deadline`,
/// `start.elapsed() < timeout`, bare `loop` breaking on deadline expiry) must be classified
/// as bounded, while bare `loop { ... }` without break still fires as `HazardousUnboundedLoop`.
#[test]
fn test_checked_saturating_counters_and_deadline_loops() {
    let code = r#"
        fn bounded_counters_and_deadlines(limit: usize, deadline: Instant, timeout: Duration) {
            let mut i: usize = 0;
            while i < limit {
                i = i.saturating_add(1);
            }
            let mut idx: usize = 0;
            while let Some(next) = idx.checked_add(1) {
                if next >= limit {
                    break;
                }
                idx = next;
            }
            while Instant::now() < deadline {
                poll_once();
            }
            let start = Instant::now();
            while start.elapsed() < timeout && !is_ready() {
                poll_once();
            }
            loop {
                if start.elapsed() >= timeout {
                    break;
                }
                poll_once();
            }
        }

        fn bare_unbounded() {
            loop {
                spin_forever();
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let bounded: Vec<_> = metrics
        .findings
        .iter()
        .filter(|f| f.fn_name == "bounded_counters_and_deadlines")
        .collect();
    assert_eq!(bounded.len(), 5);
    assert_eq!(
        bounded[0].classification,
        LoopClassification::CounterBoundedWhile
    );
    assert_eq!(
        bounded[1].classification,
        LoopClassification::CounterBoundedWhile
    );
    assert_eq!(
        bounded[2].classification,
        LoopClassification::DeadlineBoundedLoop
    );
    assert_eq!(
        bounded[3].classification,
        LoopClassification::DeadlineBoundedLoop
    );
    assert_eq!(
        bounded[4].classification,
        LoopClassification::DeadlineBoundedLoop
    );
    for f in &bounded {
        assert!(f.classification.is_bounded(), "expected bounded: {f:?}");
    }

    let bare = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "bare_unbounded")
        .unwrap();
    assert!(!bare.classification.is_bounded());
    assert_eq!(
        bare.classification,
        LoopClassification::HazardousUnboundedLoop
    );
}

#[test]
fn test_v1_compound_counter_requires_unconditional_monotonic_progress_and_const_bound() {
    let code = r#"
        fn cond_progress(len: usize, keep_running: bool, advance: bool) {
            let mut i = 0;
            while i < len && keep_running {
                if advance {
                    i += 1;
                }
            }
        }

        fn early_continue_skips_step(len: usize, keep_running: bool, skip: bool) {
            let mut i = 0;
            while i < len && keep_running {
                if skip {
                    continue;
                }
                i += 1;
            }
        }

        fn reset_counter(len: usize, keep_running: bool, bad: bool) {
            let mut i = 0;
            while i < len && keep_running {
                if bad {
                    i = 0;
                }
                i += 1;
            }
        }

        fn decrement_counter(len: usize, keep_running: bool, back: bool) {
            let mut i = 0;
            while i < len && keep_running {
                if back {
                    i -= 1;
                }
                i += 1;
            }
        }

        fn mutated_bound(mut len: usize, keep_running: bool) {
            let mut i = 0;
            while i < len && keep_running {
                len += 1;
                i += 1;
            }
        }

        fn genuine_unconditional(len: usize, keep_running: bool, skip: bool) {
            let mut i = 0;
            while i < len && keep_running {
                work(i);
                i += 1;
            }
            let mut j = 0;
            while j < len && keep_running {
                if skip {
                    j += 1;
                    continue;
                }
                j += 1;
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    for bad_fn in [
        "cond_progress",
        "early_continue_skips_step",
        "reset_counter",
        "decrement_counter",
        "mutated_bound",
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == bad_fn)
            .unwrap_or_else(|| panic!("missing finding for {bad_fn}"));
        assert!(
            !f.classification.is_bounded(),
            "{bad_fn} must remain unbounded, got: {f:?}"
        );
    }

    let good: Vec<_> = metrics
        .findings
        .iter()
        .filter(|f| f.fn_name == "genuine_unconditional")
        .collect();
    assert_eq!(good.len(), 2);
    for f in good {
        assert!(f.classification.is_bounded(), "expected bounded: {f:?}");
        assert_eq!(f.classification, LoopClassification::CounterBoundedWhile);
    }
}

#[test]
fn test_v2_collection_shrinking_requires_unconditional_shrink_and_no_replacement() {
    let code = r#"
        fn conditional_shrink(v: &mut Vec<u32>) {
            while !v.is_empty() {
                if false {
                    v.pop();
                }
            }
        }

        fn early_continue_skips_shrink(v: &mut Vec<u32>, skip: bool) {
            while !v.is_empty() {
                if skip {
                    continue;
                }
                let _ = v.pop();
            }
        }

        fn reassign_replacement(mut v: Vec<u32>) {
            while let Some(x) = v.pop() {
                v = vec![x];
            }
        }

        fn mem_replace_refill(mut v: Vec<u32>) {
            while let Some(x) = v.pop() {
                let _ = std::mem::replace(&mut v, vec![x]);
            }
        }

        fn mut_ref_helper_escape(mut v: Vec<u32>) {
            while let Some(x) = v.pop() {
                maybe_refill(&mut v, x);
            }
        }

        fn genuine_drains(v: &mut Vec<u32>, w: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                process(x);
            }
            while !w.is_empty() {
                let x = w.pop();
                process(x);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    for bad_fn in [
        "conditional_shrink",
        "early_continue_skips_shrink",
        "reassign_replacement",
        "mem_replace_refill",
        "mut_ref_helper_escape",
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == bad_fn)
            .unwrap_or_else(|| panic!("missing finding for {bad_fn}"));
        assert!(
            !f.classification.is_bounded(),
            "{bad_fn} must remain unbounded, got: {f:?}"
        );
    }

    let good: Vec<_> = metrics
        .findings
        .iter()
        .filter(|f| f.fn_name == "genuine_drains")
        .collect();
    assert_eq!(good.len(), 2);
    for f in good {
        assert!(f.classification.is_bounded(), "expected bounded: {f:?}");
        assert_eq!(
            f.classification,
            LoopClassification::CollectionShrinkingWhile
        );
    }
}

#[test]
fn test_v3_iterator_drain_requires_provably_finite_source_and_no_reset() {
    let code = r#"
        fn infinite_repeat() {
            let mut it = std::iter::repeat(1);
            while let Some(x) = it.next() {
                consume(x);
            }
        }

        fn infinite_cycle(v: &[u32]) {
            let mut it = v.iter().cycle();
            while let Some(x) = it.next() {
                consume(x);
            }
        }

        fn resetting_iterator(items: &[u32]) {
            let mut it = items.iter();
            while let Some(x) = it.next() {
                it = items.iter();
                consume(x);
            }
        }

        fn opaque_iterator(mut it: impl Iterator<Item = u32>) {
            while let Some(x) = it.next() {
                consume(x);
            }
        }

        fn provably_finite<S>(items: &[u32], rows: &mut Rows, seq: &mut S) -> Result<(), Error> {
            let mut it = items.iter();
            while let Some(x) = it.next() {
                consume(x);
            }
            while let Some(r) = rows.next()? {
                consume(r);
            }
            while let Some(e) = seq.next_element()? {
                consume(e);
            }
            let mut bounded = std::iter::repeat(1).take(10);
            while let Some(x) = bounded.next() {
                consume(x);
            }
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    for bad_fn in [
        "infinite_repeat",
        "infinite_cycle",
        "resetting_iterator",
        "opaque_iterator",
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == bad_fn)
            .unwrap_or_else(|| panic!("missing finding for {bad_fn}"));
        assert!(
            !f.classification.is_bounded(),
            "{bad_fn} must remain unbounded, got: {f:?}"
        );
    }

    let good: Vec<_> = metrics
        .findings
        .iter()
        .filter(|f| f.fn_name == "provably_finite")
        .collect();
    assert_eq!(good.len(), 4);
    for f in good {
        assert!(f.classification.is_bounded(), "expected bounded: {f:?}");
        assert_eq!(f.classification, LoopClassification::IteratorDrainWhile);
    }
}

#[test]
fn test_v1_shadowed_counter_never_counts_as_progress() {
    let code = r#"
        fn shadowed_let_counter(n: usize, run: bool) {
            let i = 0;
            while i < n && run {
                let mut i = 0;
                i += 1;
            }
        }

        fn shadowed_tuple_let_counter(n: usize, run: bool) {
            let i = 0;
            while i < n && run {
                let (mut i, _) = (0, 0);
                i += 1;
            }
        }

        fn shadowed_if_let_counter_no_else(n: usize, run: bool, opt: Option<usize>) {
            let mut i = 0;
            while i < n && run {
                if let Some(mut i) = opt {
                    i += 1;
                }
            }
        }

        fn shadowed_if_let_counter(n: usize, run: bool, opt: Option<usize>) {
            let mut i = 0;
            while i < n && run {
                if let Some(mut i) = opt {
                    i += 1;
                } else {
                    i += 1;
                }
            }
        }

        fn shadowed_match_arm_counter(n: usize, run: bool, opt: Option<usize>) {
            let mut i = 0;
            while i < n && run {
                match opt {
                    Some(mut i) => {
                        i += 1;
                    }
                    None => {
                        i += 1;
                    }
                }
            }
        }

        fn unshadowed_counter_bounded(n: usize, run: bool) {
            let mut i = 0;
            while i < n && run {
                i += 1;
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    for bad_fn in [
        "shadowed_let_counter",
        "shadowed_tuple_let_counter",
        "shadowed_if_let_counter_no_else",
        "shadowed_if_let_counter",
        "shadowed_match_arm_counter",
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == bad_fn)
            .unwrap_or_else(|| panic!("missing finding for {bad_fn}"));
        assert!(
            !f.classification.is_bounded(),
            "{bad_fn} must remain unbounded, got: {f:?}"
        );
    }

    let good = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "unshadowed_counter_bounded")
        .unwrap();
    assert!(
        good.classification.is_bounded(),
        "expected bounded: {good:?}"
    );
    assert_eq!(good.classification, LoopClassification::CounterBoundedWhile);
}

#[test]
fn test_v2_collection_reborrow_destructure_clone_from_and_shadowed_shrink() {
    let code = r#"
        fn refill(v: &mut Vec<u32>, x: u32) {
            v.push(x);
        }

        fn implicit_reborrow_escape(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                refill(v, x);
            }
        }

        fn destructure_tuple_replace(mut v: Vec<u32>) {
            while let Some(x) = v.pop() {
                (v,) = (vec![x],);
            }
        }

        fn destructure_slice_replace(mut v: Vec<u32>) {
            while let Some(x) = v.pop() {
                [v] = [vec![x]];
            }
        }

        fn deref_replace(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                *v = vec![x];
            }
        }

        fn destructure_struct_replace(mut v: Vec<u32>) {
            while let Some(x) = v.pop() {
                S { f: v } = make_s(vec![x]);
            }
        }

        fn shadowed_inner_collection_shrink(v: &mut Vec<u32>) {
            while !v.is_empty() {
                let mut v = vec![1];
                v.pop();
            }
        }

        fn clone_from_refill(v: &mut Vec<u32>, src: &Vec<u32>) {
            while let Some(_x) = v.pop() {
                v.clone_from(src);
            }
        }

        fn reborrow_alias_refill(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                let w = v;
                w.push(x);
            }
        }

        fn genuine_shrink_with_read(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                let _ = v.len();
                process(x);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    for bad_fn in [
        "implicit_reborrow_escape",
        "destructure_tuple_replace",
        "destructure_slice_replace",
        "deref_replace",
        "destructure_struct_replace",
        "shadowed_inner_collection_shrink",
        "clone_from_refill",
        "reborrow_alias_refill",
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == bad_fn)
            .unwrap_or_else(|| panic!("missing finding for {bad_fn}"));
        assert!(
            !f.classification.is_bounded(),
            "{bad_fn} must remain unbounded, got: {f:?}"
        );
    }

    let good = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "genuine_shrink_with_read")
        .unwrap();
    assert!(
        good.classification.is_bounded(),
        "expected bounded: {good:?}"
    );
    assert_eq!(
        good.classification,
        LoopClassification::CollectionShrinkingWhile
    );
}

#[test]
fn test_v3_iterator_method_reset_flat_map_opaque_into_iter_and_shadowing() {
    let code = r#"
        fn method_reset_clone_from() {
            let mut it = 0..1;
            while let Some(x) = it.next() {
                it.clone_from(&(0..1));
                std::hint::black_box(x);
            }
        }

        fn implicit_reborrow_reset_iter() {
            let mut it = 0..1;
            while let Some(x) = it.next() {
                reset_iter(it);
                consume(x);
            }
        }

        fn destructuring_reset_iter() {
            let mut it = 0..1;
            while let Some(x) = it.next() {
                (it,) = (0..1,);
                consume(x);
            }
        }

        fn non_finite_flat_map() {
            let mut it = (0..1).flat_map(|_| std::iter::repeat(1));
            while let Some(x) = it.next() {
                consume(x);
            }
        }

        fn non_finite_flatten(nested: Vec<std::iter::Repeat<u32>>) {
            let mut it = nested.into_iter().flatten();
            while let Some(x) = it.next() {
                consume(x);
            }
        }

        fn drain_opaque_into_iter(src: impl Iterator<Item = u32>) {
            let mut it = src.into_iter();
            while let Some(x) = it.next() {
                consume(x);
            }
        }

        fn if_let_shadowing_outer_finite() {
            let it = 0..1;
            if let Some(mut it) = get_unknown_iter() {
                while let Some(x) = it.next() {
                    consume(x);
                }
            }
        }

        fn match_shadowing_outer_finite() {
            let it = 0..1;
            match get_unknown_iter() {
                Some(mut it) => {
                    while let Some(x) = it.next() {
                        consume(x);
                    }
                }
                None => {}
            }
        }

        fn destructuring_let_shadowing_outer_finite() {
            let it = 0..1;
            let (mut it, _) = get_unknown_pair();
            while let Some(x) = it.next() {
                consume(x);
            }
        }

        fn reborrow_alias_reset_iter(it: &mut std::ops::Range<u32>) {
            while let Some(x) = it.next() {
                let other = it;
                *other = 0..1;
                consume(x);
            }
        }

        fn genuine_finite_drains<S>(
            items: &[u32],
            n: usize,
            rows: &mut Rows,
            seq: &mut S,
        ) -> Result<(), Error> {
            let mut a = items.iter();
            while let Some(x) = a.next() {
                consume(x);
            }
            let mut b = 0..n;
            while let Some(x) = b.next() {
                consume(x);
            }
            let mut c = vec![1, 2].into_iter();
            while let Some(x) = c.next() {
                consume(x);
            }
            let mut d = std::iter::repeat(1).take(10);
            while let Some(x) = d.next() {
                consume(x);
            }
            while let Some(r) = rows.next()? {
                consume(r);
            }
            while let Some(e) = seq.next_element()? {
                consume(e);
            }
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    for bad_fn in [
        "method_reset_clone_from",
        "implicit_reborrow_reset_iter",
        "destructuring_reset_iter",
        "non_finite_flat_map",
        "non_finite_flatten",
        "drain_opaque_into_iter",
        "if_let_shadowing_outer_finite",
        "match_shadowing_outer_finite",
        "destructuring_let_shadowing_outer_finite",
        "reborrow_alias_reset_iter",
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == bad_fn)
            .unwrap_or_else(|| panic!("missing finding for {bad_fn}"));
        assert!(
            !f.classification.is_bounded(),
            "{bad_fn} must remain unbounded, got: {f:?}"
        );
    }

    let good: Vec<_> = metrics
        .findings
        .iter()
        .filter(|f| f.fn_name == "genuine_finite_drains")
        .collect();
    assert_eq!(good.len(), 6);
    for f in good {
        assert!(f.classification.is_bounded(), "expected bounded: {f:?}");
        assert_eq!(f.classification, LoopClassification::IteratorDrainWhile);
    }
}

#[test]
fn test_v1_while_let_chain_condition_shadows_counter_collection_and_iter() {
    let code = r#"
        fn while_let_chain_shadowed_counter(n: usize) {
            let i = 0;
            while i < n && let Some(mut i) = Some(0usize) {
                i += 1;
            }
        }

        fn while_let_chain_leading_shadowed_counter(n: usize) {
            let mut i = 0;
            while let Some(mut i) = Some(0usize) && i < n {
                i += 1;
            }
        }

        fn while_let_chain_shadowed_checked_counter() {
            let idx: usize = 0;
            while let Some(next) = idx.checked_add(1) && let Some(mut idx) = Some(0usize) {
                idx = next;
            }
        }

        fn while_let_chain_shadowed_checked_next() {
            let mut idx: usize = 0;
            while let Some(next) = idx.checked_add(1) && let Some(next) = Some(0usize) {
                idx = next;
            }
        }

        fn while_let_chain_shadowed_collection_shrink(v: &mut Vec<u32>) {
            while !v.is_empty() && let Some(mut v) = Some(vec![1u32]) {
                v.pop();
            }
        }

        fn while_let_chain_recreated_collection_pop() {
            while let Some(mut v) = Some(vec![1u32]) && let Some(x) = v.pop() {
                consume(x);
            }
        }

        fn while_let_chain_recreated_finite_iter() {
            let mut it = 0..1;
            while let Some(mut it) = Some(0..1) && let Some(x) = it.next() {
                consume(x);
            }
        }

        fn while_let_chain_recreated_cursor() {
            while let Some(mut seq) = make_seq() && let Some(e) = seq.next_element() {
                consume(e);
            }
        }

        fn while_let_chain_cond_alias_counter(n: usize) {
            let mut i = 0;
            while i < n && let Some(r) = Some(&mut i) {
                *r = 0;
                i += 1;
            }
        }

        fn while_let_chain_cond_alias_collection(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() && let Some(alias) = Some(v) {
                alias.push(x);
            }
        }

        fn while_let_chain_cond_alias_iter(it: &mut std::ops::Range<u32>) {
            while let Some(_) = it.next() && let Some(alias) = Some(it) {
                *alias = 0..1;
            }
        }

        fn while_let_chain_genuine_counter(n: usize, opt: Option<u32>) {
            let mut i = 0;
            while i < n && let Some(x) = opt {
                consume(x);
                i += 1;
            }
        }

        fn while_let_chain_genuine_collection(v: &mut Vec<u32>, opt: Option<u32>) {
            while !v.is_empty() && let Some(tag) = opt {
                consume(tag);
                v.pop();
            }
        }

        fn while_let_chain_genuine_iter(it: &mut std::ops::Range<u32>, opt: Option<u32>) {
            while let Some(x) = it.next() && let Some(tag) = opt {
                consume((x, tag));
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    for bad_fn in [
        "while_let_chain_shadowed_counter",
        "while_let_chain_leading_shadowed_counter",
        "while_let_chain_shadowed_checked_counter",
        "while_let_chain_shadowed_checked_next",
        "while_let_chain_shadowed_collection_shrink",
        "while_let_chain_recreated_collection_pop",
        "while_let_chain_recreated_finite_iter",
        "while_let_chain_recreated_cursor",
        "while_let_chain_cond_alias_counter",
        "while_let_chain_cond_alias_collection",
        "while_let_chain_cond_alias_iter",
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == bad_fn)
            .unwrap_or_else(|| panic!("missing finding for {bad_fn}"));
        assert!(
            !f.classification.is_bounded(),
            "{bad_fn} must remain unbounded, got: {f:?}"
        );
    }

    let good_counter = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "while_let_chain_genuine_counter")
        .unwrap();
    assert_eq!(
        good_counter.classification,
        LoopClassification::CounterBoundedWhile
    );

    let good_coll = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "while_let_chain_genuine_collection")
        .unwrap();
    assert_eq!(
        good_coll.classification,
        LoopClassification::CollectionShrinkingWhile
    );

    let good_iter = metrics
        .findings
        .iter()
        .find(|f| f.fn_name == "while_let_chain_genuine_iter")
        .unwrap();
    assert_eq!(
        good_iter.classification,
        LoopClassification::IteratorDrainWhile
    );
}

#[test]
fn test_v2_v3_match_and_control_flow_escape_with_shadowed_arm_controls() {
    let code = r#"
        fn refill(v: &mut Vec<u32>, x: u32) {
            v.push(x);
        }

        fn reset(it: &mut std::ops::Range<u32>) {
            *it = 0..1;
        }

        fn match_arm_collection_escape(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                refill(match true { true => v, false => v }, x);
            }
        }

        fn match_arm_iterator_escape(it: &mut std::ops::Range<u32>) {
            while let Some(_) = it.next() {
                reset(match true { true => it, false => it });
            }
        }

        fn match_arm_typed_local_alias_collection(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                let alias: &mut Vec<u32> = match true { true => v, false => v };
                alias.push(x);
            }
        }

        fn match_arm_typed_local_alias_iterator(it: &mut std::ops::Range<u32>) {
            while let Some(_) = it.next() {
                let alias: &mut std::ops::Range<u32> = match true { true => it, false => it };
                *alias = 0..1;
            }
        }

        fn match_receiver_method_push_escape(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                (match true { true => v, false => v }).push(x);
            }
        }

        fn match_deref_assign_iterator_escape(it: &mut std::ops::Range<u32>) {
            while let Some(_) = it.next() {
                *(match true { true => it, false => it }) = 0..1;
            }
        }

        fn match_mixed_shadowed_and_unshadowed_arm_escape(
            v: &mut Vec<u32>,
            opt: Option<&mut Vec<u32>>,
        ) {
            while let Some(x) = v.pop() {
                refill(match opt { Some(v) => v, None => v }, x);
            }
        }

        fn labeled_block_escape(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                refill('b: { break 'b v; }, x);
            }
        }

        fn unsafe_block_escape(it: &mut std::ops::Range<u32>) {
            while let Some(_) = it.next() {
                reset(unsafe { it });
            }
        }

        fn array_index_escape(v: &mut Vec<u32>) {
            while let Some(x) = v.pop() {
                refill([v][0], x);
            }
        }

        fn shadowed_match_arm_collection_control(
            v: &mut Vec<u32>,
            opt: Option<&mut Vec<u32>>,
            other: &mut Vec<u32>,
        ) {
            while let Some(x) = v.pop() {
                refill(match opt { Some(v) => v, None => other }, x);
            }
        }

        fn shadowed_match_arm_iterator_control(
            it: &mut std::ops::Range<u32>,
            opt: Option<&mut std::ops::Range<u32>>,
            other: &mut std::ops::Range<u32>,
        ) {
            while let Some(_) = it.next() {
                reset(match opt { Some(it) => it, None => other });
            }
        }

        fn shadowed_if_let_collection_control(
            v: &mut Vec<u32>,
            opt: Option<&mut Vec<u32>>,
            other: &mut Vec<u32>,
        ) {
            while let Some(x) = v.pop() {
                refill(if let Some(v) = opt { v } else { other }, x);
            }
        }

        fn index_read_in_counter_control(v: &mut Vec<u32>) {
            let mut i = 0;
            while i < v.len() {
                let x = v[i];
                consume(x);
                i += 1;
            }
        }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    for bad_fn in [
        "match_arm_collection_escape",
        "match_arm_iterator_escape",
        "match_arm_typed_local_alias_collection",
        "match_arm_typed_local_alias_iterator",
        "match_receiver_method_push_escape",
        "match_deref_assign_iterator_escape",
        "match_mixed_shadowed_and_unshadowed_arm_escape",
        "labeled_block_escape",
        "unsafe_block_escape",
        "array_index_escape",
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == bad_fn)
            .unwrap_or_else(|| panic!("missing finding for {bad_fn}"));
        assert!(
            !f.classification.is_bounded(),
            "{bad_fn} must remain unbounded, got: {f:?}"
        );
    }

    for (good_fn, expected) in [
        (
            "shadowed_match_arm_collection_control",
            LoopClassification::CollectionShrinkingWhile,
        ),
        (
            "shadowed_match_arm_iterator_control",
            LoopClassification::IteratorDrainWhile,
        ),
        (
            "shadowed_if_let_collection_control",
            LoopClassification::CollectionShrinkingWhile,
        ),
        (
            "index_read_in_counter_control",
            LoopClassification::CounterBoundedWhile,
        ),
    ] {
        let f = metrics
            .findings
            .iter()
            .find(|f| f.fn_name == good_fn)
            .unwrap_or_else(|| panic!("missing finding for {good_fn}"));
        assert!(
            f.classification.is_bounded(),
            "{good_fn} should be bounded: {f:?}"
        );
        assert_eq!(
            f.classification, expected,
            "wrong class for {good_fn}: {f:?}"
        );
    }
}
