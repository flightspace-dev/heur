use super::analysis::analyze_parsed_file_with_config;
use super::patterns::line_comment;
use super::type_index::OkMethodIndex;
use super::*;
use crate::metrics::assurance::AssuranceConfig;
use std::path::Path;

#[test]
fn test_let_wildcard_delegated_to_t2_hir_not_syntactically_guessed() {
    let code = r#"
    fn do_work() -> Result<(), String> { Ok(()) }
    fn swallow() {
        let _ = do_work();
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_functions, 2);
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "swallow")
        .unwrap();
    // `let _ = <Result>` is strictly owned by T2 `HirWildcardDiscard`, never
    // syntactically guessed in T1 ESPEI.
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.panic, 0);
    assert_eq!(f.blind_default, 0);
    assert_eq!(f.handled, 0);
    assert_eq!(f.total_sites, 0);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_swallowed_ok_statement_without_syntactic_let_ok_guessing() {
    let code = r#"
    fn process(res: Result<i32, String>) {
        res.ok();
        let _ = res.ok();
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "process")
        .unwrap();
    // Statement `res.ok();` is caught syntactically; `let _ = res.ok();` is owned by T2 HIR.
    assert_eq!(f.swallowed, 1);
    // ESPEI = 3*1 / (1 + 0 + 1 + 0) = 3 / 2 = 1.5
    assert!((f.espei - 1.5).abs() < 1e-6);
}

#[test]
fn test_swallowed_if_let_ok_no_else() {
    let code = r#"
    fn check_with_else(res: Result<i32, String>) {
        if let Ok(_) = res {
            println!("ok");
        } else {
            println!("err");
        }
    }
    fn check_without_else(res: Result<i32, String>) {
        if let Ok(_) = res {
            println!("silent ok");
        }
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f_else = metrics
        .functions
        .iter()
        .find(|f| f.name == "check_with_else")
        .unwrap();
    assert_eq!(f_else.swallowed, 0);

    let f_no_else = metrics
        .functions
        .iter()
        .find(|f| f.name == "check_without_else")
        .unwrap();
    assert_eq!(f_no_else.swallowed, 1);
    assert!((f_no_else.espei - 1.5).abs() < 1e-6);
}

#[test]
fn test_blind_default_calls() {
    let code = r#"
    fn fallback(opt: Option<i32>) {
        let _a = opt.unwrap_or_default();
        let _b = opt.unwrap_or(42);
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "fallback")
        .unwrap();
    assert_eq!(f.blind_default, 2);
    assert_eq!(f.swallowed, 0);
    // With 0.0 weight in numerator, unwrap_or/unwrap_or_default do not penalize ESPEI:
    // ESPEI = 0*2 / (1 + 0 + 0 + 0 + 2) = 0.0
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_panic_calls() {
    let code = r#"
    fn panic_sites(res: Result<i32, String>) {
        let _a = res.unwrap();
        let _b = res.expect("fatal");
        panic!("crash");
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "panic_sites")
        .unwrap();
    assert_eq!(f.panic, 3);
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.blind_default, 0);
    assert_eq!(f.handled, 0);
    // ESPEI = 2*3 / (1 + 0 + 0 + 3 + 0) = 6.0 / 4.0 = 1.5
    assert!((f.espei - 1.5).abs() < 1e-6);
}

#[test]
fn test_handled_constructs() {
    let code = r#"
    fn handled_suite(res: Result<i32, String>, opt: Option<i32>) -> Result<i32, String> {
        let _q = res?;
        let _me = res.map_err(|e| format!("{e}"));
        let _at = res.and_then(|v| Ok(v + 1));
        let _oe = res.unwrap_or_else(|_| 0);
        match res {
            Ok(v) => println!("{v}"),
            Err(e) => eprintln!("{e}"),
        }
        match opt {
            Some(x) => println!("{x}"),
            None => (),
        }
        Ok(0)
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "handled_suite")
        .unwrap();
    assert_eq!(f.handled, 6);
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.panic, 0);
    assert_eq!(f.blind_default, 0);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_mixed_function_espei() {
    let code = r#"
    fn do_work() -> Result<(), String> { Ok(()) }
    fn mixed(res: Result<i32, String>, opt: Option<i32>) -> Result<(), String> {
        do_work().ok(); // 1 swallowed
        let _q = res?; // 1 handled (?)
        let _p = opt.unwrap(); // 1 panic
        let _d = opt.unwrap_or_default(); // 1 blind_default
        match res {
            Ok(_) => (),
            Err(_) => (),
        } // 1 handled
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "mixed")
        .unwrap();
    assert_eq!(f.swallowed, 1);
    assert_eq!(f.panic, 1);
    assert_eq!(f.blind_default, 1);
    assert_eq!(f.handled, 2); // ? and match Ok/Err
                              // ESPEI = (3*1 + 2*1 + 0*1) / (1 + 2 + 1 + 1 + 1) = 5 / 6 = 0.83333333...
    assert!((f.espei - (5.0 / 6.0)).abs() < 1e-6);
}

#[test]
fn test_whitelisted_wildcard_calls_not_swallowed() {
    let code = r#"
    fn test_channels_and_spans() {
        let _ = tx.send(42);
        let _ = tx.try_send(42);
        let _ = span.enter();
        let _ = set.insert(1);
        let _ = map.remove(&1);
        let _ = writer.write(b"data");
        let _ = writer.write_all(b"data");
        let _ = writer.write_fmt(args);
        let _ = writer.flush();
        let _ = thread::spawn(|| {});
        let _ = handle.join();
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.functions[0];
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_cfg_test_module_excluded_from_production_espei() {
    let code = r#"
    fn prod_fn() -> Result<(), ()> {
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_something() {
            let _ = prod_fn().unwrap();
            panic!("test fail");
        }
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    // Only prod_fn should be analyzed
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.functions[0].name, "prod_fn");
    assert_eq!(metrics.swallowed_count, 0);
    assert_eq!(metrics.panic_count, 0);
    assert_eq!(metrics.functions[0].espei, 0.0);
}

#[test]
fn test_espei_denominator_bounds_panics() {
    let code = r#"
    fn many_panics() {
        a.unwrap();
        b.unwrap();
        c.unwrap();
        d.unwrap();
        e.unwrap();
        f.unwrap();
        g.unwrap();
        h.unwrap();
        i.unwrap();
        j.unwrap();
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = &metrics.functions[0];
    assert_eq!(f.panic, 10);
    // Numerator = 2 * 10 = 20.0
    // Denominator = 1 + 10 = 11.0
    // ESPEI = 20 / 11 = 1.818181... strictly < 2.0 (and <= 3.0)
    assert!((f.espei - (20.0 / 11.0)).abs() < 1e-6);
    assert!(f.espei <= 3.0);
}

#[test]
fn test_acknowledged_poison_recovery_and_unjustified_bypasses() {
    let code = r#"
    use std::sync::Mutex;
    fn reply(m: &Mutex<u8>) {
        // The state may remain valid because writes are atomic.
        let _g = m.lock().unwrap_or_else(|e| e.into_inner());
        // ignore
        let _g2 = m.lock().unwrap_or_else(|e| e.into_inner());
        let _g3 = m.lock().unwrap_or_else(|e| e.into_inner());
        // The requester may have stopped waiting.

        let _g4 = m.lock().unwrap_or_else(|e| e.into_inner());
    }
    "#;
    let metrics = analyze_source("reply.rs", code).unwrap();
    let f = &metrics.functions[0];
    assert_eq!(f.acknowledged, 1);
    assert_eq!(f.poison_bypass, 3);
    assert_eq!(metrics.acknowledged_count, 1);
    assert_eq!(metrics.poison_bypass_count, 3);
    assert_eq!(f.total_sites, 4);
    assert_eq!(metrics.findings.len(), 4);
    let json = serde_json::to_value(&metrics).unwrap();
    assert_eq!(json["acknowledged_count"], 1);
    assert_eq!(json["findings"][0]["kind"], "acknowledged");
    assert_eq!(json["findings"][1]["kind"], "poison_bypass");
    assert_eq!(json["findings"][2]["kind"], "poison_bypass");
    assert_eq!(json["findings"][3]["kind"], "poison_bypass");
}

#[test]
fn test_acknowledgement_boundaries() {
    let code = r#"
    use std::sync::Mutex;
    fn cases(m: &Mutex<u8>) {
        // The requester may have left.
        // The reply is now optional.
        let _g1 = m.lock().unwrap_or_else(|e| e.into_inner());
        // intentional
        let _g2 = m.lock().unwrap_or_else(|e| e.into_inner());
        // ok
        let _g3 = m.lock().unwrap_or_else(|e| e.into_inner());
        // The requester may have left.
        fallible().ok();
        let text = "// The requester may have left.";
        let _g4 = m.lock().unwrap_or_else(|e| e.into_inner());
    }
    "#;
    let metrics = analyze_source("cases.rs", code).unwrap();
    assert_eq!(metrics.acknowledged_count, 1);
    assert_eq!(metrics.poison_bypass_count, 3);
    assert_eq!(metrics.swallowed_count, 1);
    assert_eq!(metrics.findings[0].kind, ErrorHandlingKind::Acknowledged);
    assert_eq!(metrics.findings[3].kind, ErrorHandlingKind::Swallowed); // .ok()
}

#[test]
fn test_trailing_comment_justification() {
    let code = r#"
    use std::sync::Mutex;
    fn trailing(m: &Mutex<u8>) {
        let _g1 = m.lock().unwrap_or_else(|e| e.into_inner()); // The requester may have stopped waiting.
        let _g2 = m.lock().unwrap_or_else(|e| e.into_inner()); // ignore
        let _g3 = m.lock().unwrap_or_else(|e| e.into_inner()); // ok
        let _g4 = m.lock().unwrap_or_else(|e| e.into_inner()); // intentional
    }
    "#;
    let metrics = analyze_source("trailing.rs", code).unwrap();
    assert_eq!(metrics.acknowledged_count, 1);
    assert_eq!(metrics.poison_bypass_count, 3);
    assert_eq!(metrics.findings[0].kind, ErrorHandlingKind::Acknowledged);
}

#[test]
fn test_attributes_preserve_comment_adjacency() {
    let code = r#"
    use std::sync::Mutex;
    fn attributes(m: &Mutex<u8>) {
        // The file may already be gone after concurrent cleanup.
        #[allow(unused_variables)]
        let _g1 = m.lock().unwrap_or_else(|e| e.into_inner());
        // The file may already be gone after concurrent cleanup.

        #[allow(unused_variables)]
        let _g2 = m.lock().unwrap_or_else(|e| e.into_inner());
    }
    "#;
    let metrics = analyze_source("attributes.rs", code).unwrap();
    assert_eq!(metrics.acknowledged_count, 1);
    assert_eq!(metrics.poison_bypass_count, 1);
    assert_eq!(metrics.findings[0].kind, ErrorHandlingKind::Acknowledged);
    assert_eq!(metrics.findings[1].kind, ErrorHandlingKind::PoisonBypass);
}

#[test]
fn test_doc_comments_are_not_justifications() {
    let code = r#"
    use std::sync::Mutex;
    fn docs(m: &Mutex<u8>) {
        /// The requester may have stopped waiting.
        let _g = m.lock().unwrap_or_else(|e| e.into_inner());
    }
    "#;
    let metrics = analyze_source("docs.rs", code).unwrap();
    assert_eq!(metrics.acknowledged_count, 0);
    assert_eq!(metrics.poison_bypass_count, 1);
    assert_eq!(
        line_comment("//! The requester may have stopped waiting."),
        None
    );
}

#[test]
fn test_custom_ignored_wildcard_calls() {
    let mut config = AssuranceConfig::default();
    config.ignored_wildcard_calls.push("custom_log".to_string());
    let code = r#"
    fn logging() {
        let _ = custom_log();
    }
    "#;
    let metrics =
        analyze_source_with_config("test.rs", code, &config).expect("parsing should succeed");
    assert_eq!(metrics.swallowed_count, 0);
}

#[test]
fn test_let_wildcard_try_not_swallowed() {
    let code = r#"
    fn do_work() -> Result<(), String> { Ok(()) }
    fn propagate() -> Result<(), String> {
        let _ = do_work()?;
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "propagate")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 1);
    assert_eq!(f.total_sites, 1);
    assert_eq!(f.espei, 0.0);
    assert_eq!(f.panic, 0);
    assert_eq!(f.blind_default, 0);
}

#[test]
fn test_let_wildcard_await_try_not_swallowed() {
    let code = r#"
    async fn async_work() -> Result<(), String> { Ok(()) }
    async fn propagate_async() -> Result<(), String> {
        let _ = async_work().await?;
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "propagate_async")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 1);
    assert_eq!(f.total_sites, 1);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_let_wildcard_parenthesised_try_not_swallowed() {
    let code = r#"
    fn do_work() -> Result<(), String> { Ok(()) }
    fn propagate_paren() -> Result<(), String> {
        let _ = (do_work()?);
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "propagate_paren")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 1);
    assert_eq!(f.total_sites, 1);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_let_typed_wildcard_try_not_swallowed() {
    let code = r#"
    fn parse_data() -> Result<String, String> { Ok(String::new()) }
    fn propagate_typed() -> Result<(), String> {
        let _: String = parse_data()?;
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "propagate_typed")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 1);
    assert_eq!(f.total_sites, 1);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_let_typed_wildcard_parenthesised_await_try_not_swallowed() {
    let code = r#"
    async fn async_work() -> Result<String, String> { Ok(String::new()) }
    async fn run() -> Result<(), String> {
        let _: String = (async_work().await?);
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics.functions.iter().find(|f| f.name == "run").unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 1);
    assert_eq!(f.total_sites, 1);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_let_typed_wildcard_with_comment_and_map_err_try() {
    let code = r#"
    fn parse_val(s: &str) -> Result<String, String> { Ok(s.to_string()) }
    fn validate() -> Result<(), String> {
        // Validate shape before submitting to changeset.
        let _: String = parse_val("test").map_err(|e| format!("{e}"))?;
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "validate")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 2); // .map_err() and ?
    assert_eq!(f.total_sites, 2);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_let_wildcard_try_in_closure_counts_handled_without_syntactic_wildcard_guess() {
    let code = r#"
    fn swallow_closure(items: Vec<Result<i32, String>>) {
        let _ = items.into_iter().map(|x| x?);
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "swallow_closure")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 1); // ? inside the closure
    assert_eq!(f.total_sites, 1);
    assert_eq!(f.espei, 0.0);
    assert!(metrics
        .findings
        .iter()
        .any(|find| find.kind == ErrorHandlingKind::Handled && find.detail == "?"));
}

#[test]
fn test_let_wildcard_method_chain_after_try_counts_handled_only_in_t1() {
    let code = r#"
    struct Foo;
    impl Foo { fn bar(&self) -> Result<(), String> { Ok(()) } }
    fn fetch() -> Result<Foo, String> { Ok(Foo) }
    fn swallow_chain() -> Result<(), String> {
        let _ = fetch()?.bar();
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "swallow_chain")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 1); // ? on fetch()?
    assert_eq!(f.total_sites, 1);
    assert_eq!(f.espei, 0.0);
    assert!(metrics
        .findings
        .iter()
        .any(|find| find.kind == ErrorHandlingKind::Handled && find.detail == "?"));
}

#[test]
fn test_let_wildcard_try_after_method_chain_not_swallowed() {
    let code = r#"
    struct Foo;
    impl Foo { fn bar(&self) -> Result<(), String> { Ok(()) } }
    fn fetch() -> Result<Foo, String> { Ok(Foo) }
    fn propagate_chain() -> Result<(), String> {
        let _ = fetch()?.bar()?;
        Ok(())
    }
    "#;
    let metrics = analyze_source("test.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "propagate_chain")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.handled, 2); // both ? operators
    assert_eq!(f.total_sites, 2);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_user_ok_method_with_args_not_swallowed() {
    let code = r#"
    struct CliHarness {
        dir: String,
    }
    struct MirrorFixture {
        dir: String,
    }
    impl CliHarness {
        fn init() -> Self {
            Self { dir: String::new() }
        }
        fn ok(&self, args: &[&str]) -> String {
            assert!(!args.is_empty());
            String::new()
        }
    }
    impl MirrorFixture {
        fn ok(&self, args: &[&str]) -> String {
            assert!(!args.is_empty());
            String::new()
        }
    }
    fn build_fixture() -> CliHarness {
        let harness = CliHarness::init();
        harness.ok(&["init", "proj"]);
        harness.ok(&["create", "entry"]);
        let mirror = MirrorFixture { dir: String::new() };
        mirror.ok(&["init"]);
        let _ = harness.ok(&["verify"]);
        harness
    }
    "#;
    let metrics = analyze_source("fixture.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "build_fixture")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(metrics.swallowed_count, 0);
    assert_eq!(f.espei, 0.0);
}

#[test]
fn test_zero_arg_user_ok_method_across_receivers_not_swallowed() {
    let code = r#"
    struct TestWorkspace {
        root: String,
    }
    impl TestWorkspace {
        fn new() -> Self {
            Self { root: String::new() }
        }
        fn ok(&self) -> String {
            self.root.clone()
        }
        fn run(&self) {
            self.ok();
            let _ = self.ok();
        }
    }
    fn make_workspace() -> TestWorkspace {
        TestWorkspace::new()
    }
    fn exercise_receivers(param_ws: &TestWorkspace) {
        let local_ws = TestWorkspace::new();
        local_ws.ok();
        let literal_ws = TestWorkspace { root: String::from("/tmp") };
        literal_ws.ok();
        param_ws.ok();
        let helper_ws = make_workspace();
        helper_ws.ok();
        let _ = local_ws.ok();
    }
    "#;
    let metrics = analyze_source("workspace.rs", code).expect("parsing should succeed");
    let run_fn = metrics.functions.iter().find(|f| f.name == "run").unwrap();
    assert_eq!(run_fn.swallowed, 0);
    let exercise_fn = metrics
        .functions
        .iter()
        .find(|f| f.name == "exercise_receivers")
        .unwrap();
    assert_eq!(exercise_fn.swallowed, 0);
    assert_eq!(metrics.swallowed_count, 0);
}

#[test]
fn test_multi_file_user_ok_method_not_swallowed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let support_code = r#"
    pub struct CliHarness {
        pub root: String,
    }
    impl CliHarness {
        pub fn new() -> Self {
            Self { root: String::new() }
        }
        pub fn ok(&self) -> String {
            self.root.clone()
        }
    }
    "#;
    let test_file_code = r#"
    use crate::support::CliHarness;

    pub fn setup_harness() {
        let h = CliHarness::new();
        h.ok();
        let _ = h.ok();
    }
    "#;
    std::fs::write(dir.path().join("support.rs"), support_code).unwrap();
    std::fs::write(dir.path().join("test_file.rs"), test_file_code).unwrap();

    let paths = vec!["support.rs".to_string(), "test_file.rs".to_string()];
    let config = AssuranceConfig::default();
    let metrics = analyze_paths_with_config(&paths, dir.path(), &config);
    assert_eq!(metrics.swallowed_count, 0);
    let test_file_metrics = metrics
        .per_file
        .iter()
        .find(|f| f.path == "test_file.rs")
        .unwrap();
    let setup_fn = test_file_metrics
        .functions
        .iter()
        .find(|f| f.name == "setup_harness")
        .unwrap();
    assert_eq!(setup_fn.swallowed, 0);
    assert_eq!(setup_fn.espei, 0.0);
}

#[test]
fn test_genuine_result_ok_discards_still_counted() {
    let code = r#"
    async fn fallible() -> Result<i32, String> {
        Ok(1)
    }
    async fn swallow_results(mut res: Result<i32, String>, out: &mut Vec<u8>) {
        use std::io::Write;
        res.ok();
        let _ = res.ok();
        writeln!(out, "x").ok();
        fallible().await.ok();
        (&mut res).ok();
    }
    "#;
    let metrics = analyze_source("genuine.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "swallow_results")
        .unwrap();
    assert_eq!(f.swallowed, 4);
    assert_eq!(metrics.swallowed_count, 4);
    assert!(metrics
        .findings
        .iter()
        .all(|finding| finding.kind == ErrorHandlingKind::Swallowed));
}

#[test]
fn test_imported_result_alias_still_flagged() {
    let code = r#"
    use std::io::Result as Outcome;
    fn f(x: Outcome<i32>) {
        x.ok();
        let _ = x.ok();
    }
    "#;
    let metrics = analyze_source("alias.rs", code).expect("parsing should succeed");
    let f = metrics.functions.iter().find(|f| f.name == "f").unwrap();
    assert_eq!(f.swallowed, 1);
    assert_eq!(metrics.swallowed_count, 1);
}

#[test]
fn test_block_shadowing_restores_outer_result_binding() {
    let code = r#"
    struct Widget;
    impl Widget {
        fn ok(&self) -> String {
            String::new()
        }
    }
    fn f(x: Result<i32, ()>) {
        {
            let x: Widget = Widget;
            x.ok();
        }
        x.ok();
        let _ = x.ok();
    }
    "#;
    let metrics = analyze_source("shadow.rs", code).expect("parsing should succeed");
    let f = metrics.functions.iter().find(|f| f.name == "f").unwrap();
    assert_eq!(f.swallowed, 1);
    assert_eq!(metrics.swallowed_count, 1);
}

#[test]
fn test_tuple_and_unit_struct_constructors_with_user_ok() {
    let code = r#"
    struct TupleWidget(u32);
    struct UnitWidget;
    impl TupleWidget {
        fn ok(&self) -> String {
            self.0.to_string()
        }
    }
    impl UnitWidget {
        fn ok(&self) -> String {
            String::new()
        }
    }
    fn exercise_constructors() {
        TupleWidget(0).ok();
        let x = TupleWidget(0);
        x.ok();
        let _ = x.ok();
        UnitWidget.ok();
        let y = UnitWidget;
        y.ok();
        let _ = y.ok();
    }
    "#;
    let metrics = analyze_source("ctors.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "exercise_constructors")
        .unwrap();
    assert_eq!(f.swallowed, 0);
    assert_eq!(metrics.swallowed_count, 0);
}

#[test]
fn test_multi_file_factory_name_collision_disambiguates_by_module() {
    let dir = tempfile::tempdir().expect("tempdir");
    let support_code = r#"
    pub struct Widget;
    impl Widget {
        pub fn ok(&self) -> String {
            String::new()
        }
    }
    pub fn make() -> Widget {
        Widget
    }
    "#;
    let other_code = r#"
    pub fn make() -> Result<i32, String> {
        Ok(42)
    }
    "#;
    let caller_code = r#"
    use crate::support;

    pub fn use_support_only() {
        crate::support::make().ok();
        let w = support::make();
        w.ok();
        let _ = w.ok();
    }

    pub fn use_other_swallowed() {
        crate::other::make().ok();
    }
    "#;
    std::fs::write(dir.path().join("support.rs"), support_code).unwrap();
    std::fs::write(dir.path().join("other.rs"), other_code).unwrap();
    std::fs::write(dir.path().join("caller.rs"), caller_code).unwrap();

    let paths = vec![
        "support.rs".to_string(),
        "other.rs".to_string(),
        "caller.rs".to_string(),
    ];
    let config = AssuranceConfig::default();
    let metrics = analyze_paths_with_config(&paths, dir.path(), &config);
    let caller_metrics = metrics
        .per_file
        .iter()
        .find(|f| f.path == "caller.rs")
        .unwrap();
    let support_fn = caller_metrics
        .functions
        .iter()
        .find(|f| f.name == "use_support_only")
        .unwrap();
    assert_eq!(support_fn.swallowed, 0);
    let other_fn = caller_metrics
        .functions
        .iter()
        .find(|f| f.name == "use_other_swallowed")
        .unwrap();
    assert_eq!(other_fn.swallowed, 1);
    assert_eq!(metrics.swallowed_count, 1);
}

#[test]
fn test_expr_group_unwrapping_across_try_and_call_sites() {
    let code = r#"
    fn do_work() -> Result<(), String> { Ok(()) }
    fn exercise_groups(res: Result<i32, String>) -> Result<(), String> {
        let _ = do_work()?;
        let _ = do_work();
        res.ok();
        Ok(())
    }
    "#;
    let mut file = syn::parse_file(code).expect("parse");
    let wrap_in_group = |expr: syn::Expr| -> syn::Expr {
        syn::Expr::Group(syn::ExprGroup {
            attrs: Vec::new(),
            group_token: syn::token::Group::default(),
            expr: Box::new(expr),
        })
    };

    if let Some(syn::Item::Fn(func)) = file.items.get_mut(1) {
        // Wrap stmt 0 (`let _ = do_work()?;`) init expr in Expr::Group
        if let syn::Stmt::Local(local) = &mut func.block.stmts[0] {
            if let Some(init) = &mut local.init {
                let inner = (*init.expr).clone();
                *init.expr = wrap_in_group(inner);
            }
        }
        // Wrap stmt 1 (`let _ = do_work();`) init expr in Expr::Group
        if let syn::Stmt::Local(local) = &mut func.block.stmts[1] {
            if let Some(init) = &mut local.init {
                let inner = (*init.expr).clone();
                *init.expr = wrap_in_group(inner);
            }
        }
        // Wrap stmt 2 (`res.ok();`) expr in Expr::Group
        if let syn::Stmt::Expr(expr, _) = &mut func.block.stmts[2] {
            let inner = expr.clone();
            *expr = wrap_in_group(inner);
        }
    }

    let local_index = OkMethodIndex::from_file(Path::new("group.rs"), &file);
    let metrics = analyze_parsed_file_with_config(
        "group.rs",
        code,
        &file,
        &AssuranceConfig::default(),
        &local_index,
        None,
    );
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "exercise_groups")
        .unwrap();
    // `let _ = Group(do_work()?)` records 1 Handled for `?`.
    // `let _ = Group(do_work())` is left to T2 HIR (0 syntactic Swallowed).
    // `Group(res.ok());` IS swallowed (1 Swallowed).
    assert_eq!(f.handled, 1);
    assert_eq!(f.swallowed, 1);
    assert_eq!(f.acknowledged, 0);
    assert!(metrics.findings.iter().any(|find| {
        find.kind == ErrorHandlingKind::Swallowed && find.detail == ".ok() statement discard"
    }));
}

#[test]
fn test_let_wildcard_reference_and_cast_with_call_or_try() {
    let code = r#"
    fn fallible_val() -> Result<usize, String> { Ok(1) }
    fn ref_and_cast() -> Result<(), String> {
        let _ = &fallible_val()?;
        let _ = fallible_val()? as usize;
        let _ = &fallible_val();
        let _ = fallible_val() as Result<usize, String>;
        Ok(())
    }
    "#;
    let metrics = analyze_source("ref_cast.rs", code).expect("parsing should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "ref_and_cast")
        .unwrap();
    // Syntactic T1 records the 2 `?` Handled sites and leaves `let _ =` discards to T2 HIR.
    assert_eq!(f.handled, 2);
    assert_eq!(f.swallowed, 0);
    assert_eq!(f.acknowledged, 0);
    assert_eq!(f.total_sites, 2);
}

/// Regression for [[HE1096]]: tail-expression `foo().ok()` (no semicolon, returning
/// `Option<T>` as the block/function return value) must NOT be flagged as an error
/// discard, whereas statement-position `foo().ok();` MUST still be flagged.
/// Mutation proof: ignoring `_semi` on `syn::Stmt::Expr` flags `tail_ok` and
/// `branch_tail_ok` as `swallowed == 1` instead of `0`.
#[test]
fn tail_expression_ok_not_flagged_while_statement_ok_still_fires() {
    let code = r#"
    fn fallible() -> Result<i32, String> { Ok(1) }

    fn tail_ok() -> Option<i32> {
        fallible().ok()
    }

    fn branch_tail_ok(flag: bool) -> Option<i32> {
        if flag {
            fallible().ok()
        } else {
            None
        }
    }

    fn statement_ok() {
        fallible().ok();
    }
    "#;
    let metrics = analyze_source("tail_ok.rs", code).expect("parsing should succeed");
    let find = |name: &str| {
        metrics
            .functions
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("missing fn {name}"))
    };
    assert_eq!(find("tail_ok").swallowed, 0);
    assert_eq!(find("branch_tail_ok").swallowed, 0);
    assert_eq!(find("statement_ok").swallowed, 1);
    assert_eq!(metrics.swallowed_count, 1);
}

/// Single-engine split ([[HE1112]]): syntactic T1 ESPEI never guesses on
/// `let _ = ...;` discards — both non-`Result` and `Result` wildcard discards
/// emit 0 syntactic findings, leaving `let _ = <Result>` strictly to T2 HIR.
#[test]
fn let_wildcard_discards_are_not_syntactically_guessed_in_t1() {
    let code = r#"
    fn returns_bool() -> bool { true }
    fn returns_option() -> Option<i32> { Some(1) }
    fn returns_u64() -> u64 { 42 }
    fn returns_vec() -> Vec<u8> { Vec::new() }
    fn returns_unit() {}
    fn returns_result() -> Result<(), String> { Ok(()) }

    fn caller() {
        let _ = returns_bool();
        let _ = returns_option();
        let _ = returns_u64();
        let _ = returns_vec();
        let _ = returns_unit();
        let _ = returns_result();
    }
    "#;
    let metrics = analyze_source("non_result.rs", code).expect("parsing should succeed");
    let caller = metrics
        .functions
        .iter()
        .find(|f| f.name == "caller")
        .unwrap();
    assert_eq!(caller.swallowed, 0);
    assert!(metrics.findings.is_empty());
}

/// Regression for [[HE1096]]: configurable justification comment markers in
/// `AssuranceConfig::justification_comment_markers` suppress marked statement
/// `.ok();` discards on the same line or immediately preceding line while
/// unmarked sites still fire.
#[test]
fn configured_justification_comment_markers_suppress_marked_sites_only() {
    let code = r#"
    fn returns_result() -> Result<(), String> { Ok(()) }

    fn mixed_markers() {
        returns_result().ok(); // discarded-error-ok: best effort
        // discarded-error-ok:
        returns_result().ok();
        // discarded-error-ok:

        returns_result().ok();
        returns_result().ok();
    }
    "#;
    let mut config = AssuranceConfig::default();
    config
        .justification_comment_markers
        .push("// discarded-error-ok:".to_string());

    let metrics =
        analyze_source_with_config("markers.rs", code, &config).expect("parse should succeed");
    let f = metrics
        .functions
        .iter()
        .find(|f| f.name == "mixed_markers")
        .unwrap();
    assert_eq!(f.acknowledged, 2);
    assert_eq!(f.swallowed, 2);

    // Negative control: with default empty markers, short marker comments do NOT qualify.
    let unmarked = analyze_source("markers.rs", code).expect("parse should succeed");
    let f_default = unmarked
        .functions
        .iter()
        .find(|f| f.name == "mixed_markers")
        .unwrap();
    assert_eq!(f_default.acknowledged, 0);
    assert_eq!(f_default.swallowed, 4);
}
