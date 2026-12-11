use super::*;

#[test]
fn test_empty_function_no_macros() {
    let src = r#"
        fn clean_fn() -> i32 {
            let x = 42;
            x + 1
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 0);
    assert_eq!(metrics.standard_macros, 0);
    assert_eq!(metrics.custom_macros, 0);
    assert_eq!(metrics.hidden_exit_macros, 0);
    assert_eq!(metrics.mean_moem, 0.0);
    assert_eq!(metrics.max_moem, 0.0);
    assert_eq!(metrics.functions.len(), 1);
    assert_eq!(metrics.functions[0].moem, 0.0);
    assert!(metrics.findings.is_empty());
}

#[test]
fn test_standard_macros_zero_opacity() {
    let src = r#"
        fn logging_fn(val: i32) {
            println!("Value: {}", val);
            eprintln!("Error log");
            let formatted = format!("val={}", val);
            let v = vec![1, 2, 3];
            assert!(val > 0);
            debug_assert_eq!(v.len(), 3);
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 6);
    assert_eq!(metrics.standard_macros, 6);
    assert_eq!(metrics.custom_macros, 0);
    assert_eq!(metrics.hidden_exit_macros, 0);
    // MOEM = 0.0 / (1 + 6) = 0.0
    assert_eq!(metrics.functions[0].moem, 0.0);
    assert_eq!(metrics.mean_moem, 0.0);
    assert_eq!(metrics.max_moem, 0.0);
    for f in &metrics.findings {
        assert_eq!(f.category, MacroCategory::StandardLibrary);
        assert_eq!(f.hidden_exits, 0);
        assert_eq!(f.opacity_weight, 0.0);
    }
}

#[test]
fn test_custom_macro_with_hidden_exits() {
    let src = r#"
        macro_rules! my_guard {
            ($e:expr) => { return Err("early exit"); };
        }
        macro_rules! my_try {
            ($e:expr) => { $e? };
        }

        fn exit_fn(x: Option<i32>) -> Result<i32, &'static str> {
            my_guard!(());
            my_try!(x);
            Ok(0)
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 2);
    assert_eq!(metrics.standard_macros, 0);
    assert_eq!(metrics.custom_macros, 2);
    assert_eq!(metrics.hidden_exit_macros, 2);

    let f = &metrics.functions[0];
    assert_eq!(f.hidden_exit_macros, 2);
    assert!(f.moem > 1.0);

    let guard_finding = metrics
        .findings
        .iter()
        .find(|f| f.macro_name == "my_guard")
        .unwrap();
    assert_eq!(guard_finding.category, MacroCategory::ProceduralOrCustom);
    assert_eq!(guard_finding.hidden_exits, 1);
    assert!(guard_finding.opacity_weight >= 2.5);

    let try_finding = metrics
        .findings
        .iter()
        .find(|f| f.macro_name == "my_try")
        .unwrap();
    assert_eq!(try_finding.category, MacroCategory::ProceduralOrCustom);
    assert_eq!(try_finding.hidden_exits, 1);
    assert!(try_finding.opacity_weight >= 2.5);
}

#[test]
fn test_custom_macro_break_continue() {
    let src = r#"
        macro_rules! break_if {
            ($cond:expr) => { if $cond { break; } };
        }
        macro_rules! cont_if {
            ($cond:expr) => { if $cond { continue; } };
        }

        fn loop_fn() {
            for i in 0..10 {
                break_if!(i > 5);
                cont_if!(i % 2 == 0);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 2);
    assert_eq!(metrics.hidden_exit_macros, 2);
    for f in &metrics.findings {
        assert_eq!(f.hidden_exits, 1);
        assert!(f.opacity_weight >= 2.5);
    }
}

#[test]
fn test_high_token_count_custom_macro() {
    let src = r#"
        fn complex_table() {
            render_table!(
                col_a: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
                col_b: [11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
                col_c: [21, 22, 23, 24, 25, 26, 27, 28, 29, 30],
                col_d: [31, 32, 33, 34, 35, 36, 37, 38, 39, 40]
            );
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 1);
    assert_eq!(metrics.custom_macros, 1);
    assert_eq!(metrics.hidden_exit_macros, 0);

    let finding = &metrics.findings[0];
    assert!(finding.token_count >= 60);
    // (token_count / 20.0).min(3.0) == 3.0
    // weight = 0.5 + 3.0 + 0 = 3.5
    assert_eq!(finding.opacity_weight, 3.5);
    // MOEM = 3.5 / (1.0 + 1.0) = 1.75
    assert_eq!(metrics.functions[0].moem, 1.75);
}

#[test]
fn test_cfg_test_functions_excluded() {
    let src = r#"
        fn prod_fn() {
            custom_macro!(123);
        }

        #[test]
        fn test_something() {
            custom_macro!(return);
        }

        #[tokio::test]
        async fn async_test() {
            custom_macro!(return);
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn inner_test() {
                custom_macro!(return);
            }

            fn test_helper() {
                custom_macro!(return);
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    // Only prod_fn should be analyzed
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.functions[0].name, "prod_fn");
    assert_eq!(metrics.total_macros, 1);
    assert_eq!(metrics.hidden_exit_macros, 0);
    assert_eq!(metrics.findings.len(), 1);
    assert_eq!(metrics.findings[0].macro_name, "custom_macro");
}

#[test]
fn test_domain_declarative_macro() {
    let src = r#"
        fn domain_fn() {
            tracing::info!("event happened");
            tokio::select! {
                _ = async_op() => {}
            }
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 2);
    assert_eq!(
        metrics.findings[0].category,
        MacroCategory::ProceduralOrCustom
    );
    assert_eq!(
        metrics.findings[1].category,
        MacroCategory::ProceduralOrCustom
    );
}

#[test]
fn test_workspace_aggregation_and_hotspots() {
    let paths = vec!["src/lib.rs".to_string()];
    let root = Path::new("/nonexistent");
    let metrics = analyze_paths(&paths, root);
    assert!(metrics.is_empty());
}

#[test]
fn test_local_macro_guard_hidden_exit() {
    let src = r#"
        macro_rules! guard {
            ($e:expr) => {
                if !$e {
                    return Err(());
                }
            };
        }

        fn run(x: bool) -> Result<(), ()> {
            guard!(x);
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 1);
    assert_eq!(metrics.hidden_exit_macros, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.macro_name, "guard");
    assert!(f.hidden_exits >= 1, "guard!(x) must score >= 1 hidden exit");
    assert_eq!(f.argument_exits, 0);
}

#[test]
fn test_argument_exit_params() {
    let src = r#"
        fn caller() -> Result<(), ()> {
            params![f(x)?];
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 1);
    assert_eq!(metrics.hidden_exit_macros, 0);
    let f = &metrics.findings[0];
    assert_eq!(f.macro_name, "params");
    assert_eq!(
        f.hidden_exits, 0,
        "params![f(x)?] must score 0 hidden exits"
    );
    assert_eq!(
        f.argument_exits, 1,
        "params![f(x)?] must score 1 argument exit"
    );
}

#[test]
fn test_catalogue_bail_and_anyhow_bail() {
    let src = r#"
        fn check_bail() -> Result<(), ()> {
            bail!("x");
            anyhow::bail!("x");
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 2);
    assert_eq!(metrics.hidden_exit_macros, 2);
    let f1 = &metrics.findings[0];
    assert_eq!(f1.macro_name, "bail");
    assert_eq!(
        f1.hidden_exits, 1,
        "bail! must score 1 hidden exit via catalogue"
    );
    assert_eq!(f1.argument_exits, 0);

    let f2 = &metrics.findings[1];
    assert_eq!(f2.macro_name, "anyhow::bail");
    assert_eq!(
        f2.hidden_exits, 1,
        "anyhow::bail! must score 1 hidden exit via catalogue"
    );
    assert_eq!(f2.argument_exits, 0);
}

#[test]
fn test_standard_and_custom_argument_exits_identical() {
    let src = r#"
        fn compare_exits(x: Result<i32, ()>) {
            println!("{}", x?);
            custom!(x?);
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 2);
    let f_std = &metrics.findings[0];
    let f_custom = &metrics.findings[1];
    assert_eq!(f_std.macro_name, "println");
    assert_eq!(f_custom.macro_name, "custom");
    assert_eq!(
        f_std.argument_exits, f_custom.argument_exits,
        "println! and custom! must report identical argument exits"
    );
    assert_eq!(f_std.argument_exits, 1);
    assert_eq!(f_std.hidden_exits, 0);
    assert_eq!(f_custom.hidden_exits, 0);
}

#[test]
fn test_repetition_operator_not_try() {
    let src = r#"
        macro_rules! rep_macro {
            ($($e:expr)? $($x:ident)*) => {
                $( $e )?
            };
        }

        fn call_rep() {
            rep_macro!(42);
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.hidden_exits, 0, "$( ... )? must not count as try exit");
}

#[test]
fn test_sized_bound_not_try() {
    let src = r#"
        macro_rules! sized_macro {
            ($t:ty) => {
                struct Wrapper<T: ?Sized> {
                    inner: T,
                }
            };
        }

        fn call_sized() {
            sized_macro!(i32);
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.hidden_exits, 0, "?Sized must not count as try exit");
}

#[test]
fn test_transcriber_local_loop_break_not_exit() {
    let src = r#"
        macro_rules! loop_macro {
            () => {
                loop {
                    break;
                }
                while true {
                    continue;
                }
                for i in 0..5 {
                    break;
                }
            };
        }

        fn call_loop() {
            loop_macro!();
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.findings[0];
    assert_eq!(
        f.hidden_exits, 0,
        "transcriber-defined loop break/continue must not count as hidden exit"
    );
}

#[test]
fn test_transcriber_closure_exit_not_escape() {
    let src = r#"
        macro_rules! closure_macro {
            () => {
                let _f = |x: i32| {
                    return x + 1;
                };
                let _g = move |y: i32| {
                    return y * 2;
                };
                let _h = || {
                    return 0;
                };
            };
        }

        fn call_closure() {
            closure_macro!();
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    let f = &metrics.findings[0];
    assert_eq!(
        f.hidden_exits, 0,
        "transcriber-defined closure exits must not escape to caller"
    );
}

#[test]
fn test_local_macro_beats_standard_name() {
    let src = r#"
        macro_rules! println {
            () => {
                return Err(());
            };
        }

        fn run() -> Result<(), ()> {
            println!();
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.total_macros, 1);
    assert_eq!(metrics.hidden_exit_macros, 1);
    assert_eq!(metrics.hidden_exits, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.macro_name, "println");
    assert_eq!(f.category, MacroCategory::ProceduralOrCustom);
    assert_eq!(f.hidden_exits, 1);
    assert!(f.opacity_weight >= 2.5);
}

#[test]
fn test_transcriber_loops_class() {
    let src = r#"
        macro_rules! complex_loops {
            () => {
                while (true) {
                    break;
                }
                while let Some(x) = it.next() {
                    break;
                }
                for (a, b) in items.iter().enumerate() {
                    continue;
                }
                'outer: loop {
                    break 'outer;
                }
            };
        }

        macro_rules! escaping_label {
            () => {
                'outer: loop {
                    break 'caller_outer;
                }
            };
        }

        fn run() {
            complex_loops!();
            escaping_label!();
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    let f_complex = &metrics.findings[0];
    let f_escaping = &metrics.findings[1];

    assert_eq!(f_complex.macro_name, "complex_loops");
    assert_eq!(f_complex.hidden_exits, 0);

    assert_eq!(f_escaping.macro_name, "escaping_label");
    assert_eq!(f_escaping.hidden_exits, 1);
}

#[test]
fn test_tracing_sigil_vs_try() {
    let src = r#"
        fn run() -> Result<(), ()> {
            warn!(?a, b = f(x)?);
            Ok(())
        }
    "#;
    let metrics = analyze_source("test.rs", src).unwrap();
    let f = &metrics.findings[0];
    assert_eq!(
        f.argument_exits, 1,
        "warn!(?a, b = f(x)?) must score exactly 1 argument exit"
    );
    assert_eq!(f.hidden_exits, 0);
}

// -----------------------------------------------------------------------
// HE1038 resolution model: textual scope, #[macro_use], paths, exports
// -----------------------------------------------------------------------

fn finding<'m>(m: &'m FileMacroMetrics, fn_name: &str, macro_name: &str) -> &'m MacroFinding {
    m.findings
        .iter()
        .find(|f| f.fn_name == fn_name && f.macro_name == macro_name)
        .unwrap_or_else(|| panic!("no `{macro_name}!` finding in `{fn_name}`"))
}

fn file<'m>(m: &'m MacroOpacityMetrics, path: &str) -> &'m FileMacroMetrics {
    m.per_file
        .iter()
        .find(|f| f.path == path)
        .unwrap_or_else(|| panic!("no per-file entry for {path}"))
}

fn write_tree(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (rel, content) in files {
        let full = dir.path().join(rel);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, content).unwrap();
    }
    dir
}

/// A private `macro_rules!` named like a standard macro, defined inside `mod hidden`,
/// must not capture the same name outside that module.
fn assert_private_std_name_stays_private(name: &str, call: &str) {
    let src = format!(
        r#"
        mod hidden {{
            macro_rules! {name} {{
                ($($t:tt)*) => {{ return Err(()); }};
            }}
            fn inside(out: &mut String) -> Result<(), ()> {{
                {call};
                Ok(())
            }}
        }}

        fn outer(out: &mut String) -> Result<(), ()> {{
            {call};
            Ok(())
        }}
    "#
    );
    let m = analyze_source("test.rs", &src).unwrap();
    let inside = finding(&m, "inside", name);
    assert_eq!(
        inside.hidden_exits, 1,
        "`{name}!` inside `mod hidden` uses the private definition"
    );
    let outer = finding(&m, "outer", name);
    assert_eq!(
        outer.category,
        MacroCategory::StandardLibrary,
        "`{name}!` outside `mod hidden` must resolve to the standard macro"
    );
    assert_eq!(
        outer.hidden_exits, 0,
        "`{name}!` outside `mod hidden` has no hidden exit"
    );
    assert!(!outer.ambiguous);
}

#[test]
fn test_private_vec_in_module_does_not_leak() {
    assert_private_std_name_stays_private("vec", "vec![1]");
}

#[test]
fn test_private_println_in_module_does_not_leak() {
    assert_private_std_name_stays_private("println", r#"println!("x")"#);
}

#[test]
fn test_private_write_in_module_does_not_leak() {
    assert_private_std_name_stays_private("write", r#"write!(out, "x")"#);
}

#[test]
fn test_macro_use_module_exports_to_parent_and_unrelated_module_does_not() {
    let src = r#"
        #[macro_use]
        mod chosen {
            macro_rules! selected {
                () => { return Err(()); };
            }
        }

        mod other {
            macro_rules! selected {
                () => { let _quiet = 0; };
            }
        }

        fn caller() -> Result<(), ()> {
            selected!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let f = finding(&m, "caller", "selected");
    assert!(
        !f.ambiguous,
        "the #[macro_use] definition is the only visible one"
    );
    assert_eq!(
        f.hidden_exits, 1,
        "selected!() resolves to `chosen`'s exiting definition"
    );
    assert_eq!(m.ambiguous_macros, 0);
}

#[test]
fn test_macro_use_definition_not_visible_before_mod_item() {
    let src = r#"
        fn early() -> Result<(), ()> {
            selected!();
            Ok(())
        }

        #[macro_use]
        mod chosen {
            macro_rules! selected {
                () => { return Err(()); };
            }
        }

        fn late() -> Result<(), ()> {
            selected!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let early = finding(&m, "early", "selected");
    assert_eq!(
        early.hidden_exits, 0,
        "selected!() before the #[macro_use] mod sees no definition"
    );
    assert!(!early.ambiguous);
    let late = finding(&m, "late", "selected");
    assert_eq!(late.hidden_exits, 1);
}

#[test]
fn test_use_before_definition_in_same_module_not_visible() {
    let src = r#"
        fn before() -> Result<(), ()> {
            later!();
            Ok(())
        }

        macro_rules! later {
            () => { return Err(()); };
        }

        fn after() -> Result<(), ()> {
            later!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let before = finding(&m, "before", "later");
    assert_eq!(
        before.hidden_exits, 0,
        "later!() before its definition is not in scope"
    );
    assert!(
        before.detail.contains("no local definition"),
        "{}",
        before.detail
    );
    let after = finding(&m, "after", "later");
    assert_eq!(after.hidden_exits, 1);
}

#[test]
fn test_block_scoped_definition_ends_with_block() {
    let src = r#"
        fn scoped() -> Result<(), ()> {
            {
                macro_rules! inner {
                    () => { return Err(()); };
                }
                inner!();
            }
            inner!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let calls: Vec<&MacroFinding> = m
        .findings
        .iter()
        .filter(|f| f.macro_name == "inner")
        .collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].hidden_exits, 1,
        "inner!() inside its block sees the definition"
    );
    assert_eq!(
        calls[1].hidden_exits, 0,
        "inner!() after the block does not"
    );
}

#[test]
fn test_later_definition_shadows_from_that_point_only() {
    let src = r#"
        macro_rules! m {
            () => { return Err(()); };
        }

        fn first() -> Result<(), ()> {
            m!();
            Ok(())
        }

        macro_rules! m {
            () => { let _quiet = 0; };
        }

        fn second() -> Result<(), ()> {
            m!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "first", "m").hidden_exits,
        1,
        "first!() precedes the shadowing definition"
    );
    assert_eq!(
        finding(&m, "second", "m").hidden_exits,
        0,
        "second!() sees the shadowing definition"
    );
}

#[test]
fn test_local_bail_does_not_capture_qualified_anyhow_bail() {
    let src = r#"
        macro_rules! bail {
            ($($t:tt)*) => { let _logged = 0; };
        }

        fn qualified() -> Result<(), ()> {
            anyhow::bail!("x");
            Ok(())
        }

        fn bare() -> Result<(), ()> {
            bail!("x");
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let q = finding(&m, "qualified", "anyhow::bail");
    assert_eq!(
        q.hidden_exits, 1,
        "anyhow::bail! is the catalogue macro, not the local one"
    );
    let b = finding(&m, "bare", "bail");
    assert_eq!(
        b.hidden_exits, 0,
        "bare bail! after the local definition uses it"
    );
}

#[test]
fn test_local_vec_does_not_capture_std_vec() {
    let src = r#"
        macro_rules! vec {
            ($($t:tt)*) => { return Err(()); };
        }

        fn qualified() -> Result<(), ()> {
            let _v: Vec<i32> = std::vec![];
            Ok(())
        }

        fn bare() -> Result<(), ()> {
            vec![];
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let q = finding(&m, "qualified", "std::vec");
    assert_eq!(
        q.category,
        MacroCategory::StandardLibrary,
        "std::vec! is the standard macro"
    );
    assert_eq!(q.hidden_exits, 0);
    let b = finding(&m, "bare", "vec");
    assert_eq!(
        b.hidden_exits, 1,
        "bare vec! after the local definition uses it"
    );
}

#[test]
fn test_exported_macro_by_crate_path_from_child_module() {
    // The definition follows the child module, so it is not in textual scope there:
    // only the path `crate::exp!` (or `super::exp!`) reaches it.
    let src = r#"
        mod child {
            fn via_crate() -> Result<(), ()> {
                crate::exp!();
                Ok(())
            }
            fn via_super() -> Result<(), ()> {
                super::exp!();
                Ok(())
            }
            fn bare() -> Result<(), ()> {
                exp!();
                Ok(())
            }
        }

        #[macro_export]
        macro_rules! exp {
            () => { return Err(()); };
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(finding(&m, "via_crate", "crate::exp").hidden_exits, 1);
    assert_eq!(finding(&m, "via_super", "super::exp").hidden_exits, 1);
    assert_eq!(
        finding(&m, "bare", "exp").hidden_exits,
        0,
        "bare exp!() without a `use` does not reach the exported macro"
    );
}

#[test]
fn test_exported_macro_by_use_import() {
    let src = r#"
        mod importer {
            use crate::exp as renamed;
            fn via_use() -> Result<(), ()> {
                renamed!();
                Ok(())
            }
            mod nested {
                fn not_inherited() -> Result<(), ()> {
                    renamed!();
                    Ok(())
                }
            }
        }

        #[macro_export]
        macro_rules! exp {
            () => { return Err(()); };
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(finding(&m, "via_use", "renamed").hidden_exits, 1);
    assert_eq!(
        finding(&m, "not_inherited", "renamed").hidden_exits,
        0,
        "a `use` import does not reach child modules"
    );
}

#[test]
fn test_two_exported_definitions_are_ambiguous() {
    let src = r#"
        mod a {
            #[macro_export]
            macro_rules! dup {
                () => { return Err(()); };
            }
        }
        mod b {
            #[macro_export]
            macro_rules! dup {
                () => { let _quiet = 0; };
            }
        }

        fn caller() -> Result<(), ()> {
            crate::dup!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let f = finding(&m, "caller", "crate::dup");
    assert!(
        f.ambiguous,
        "two #[macro_export] dup! definitions are undecidable"
    );
    assert_eq!(f.hidden_exits, 0, "ambiguous exits are never guessed");
    assert_eq!(m.ambiguous_macros, 1);
}

#[test]
fn test_macro_cross_file_definition() {
    let guard = "macro_rules! guard { () => { return Err(()); }; }\n";
    let call = |f: &str| format!("fn {f}() -> Result<(), ()> {{ guard!(); Ok(()) }}\n");
    let lib = format!(
        "#[macro_use]\nmod macros;\nmod user;\nmod private_defs;\n#[macro_use]\n#[path = \"support/defs.rs\"]\nmod pathed;\n{}fn root_quiet() -> Result<(), ()> {{ quiet!(); pathed_exit!(); Ok(()) }}\n",
        call("root_fn")
    );
    let user = format!("mod deep;\n{}", call("user_fn"));
    let deep = call("deep_fn");
    let private_defs = "macro_rules! quiet { () => { return Err(()); }; }\n";
    let pathed = "macro_rules! pathed_exit { () => { return Err(()); }; }\n";
    let orphan = call("orphan_fn");
    let bin = call("bin_fn");
    let dir = write_tree(&[
        ("Cargo.toml", "[package]\nname = \"fixture\"\n"),
        ("src/lib.rs", &lib),
        ("src/macros.rs", guard),
        ("src/user.rs", &user),
        ("src/user/deep.rs", &deep),
        ("src/private_defs.rs", private_defs),
        ("src/support/defs.rs", pathed),
        ("src/orphan.rs", &orphan),
        ("src/bin/tool.rs", &bin),
    ]);
    // Deliberately not in module order.
    let paths: Vec<String> = [
        "src/user/deep.rs",
        "src/orphan.rs",
        "src/user.rs",
        "src/bin/tool.rs",
        "src/macros.rs",
        "src/private_defs.rs",
        "src/support/defs.rs",
        "src/lib.rs",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let m = analyze_paths_with_config(&paths, dir.path(), &AssuranceConfig::default());

    let lib_m = file(&m, "src/lib.rs");
    assert_eq!(
        finding(lib_m, "root_fn", "guard").hidden_exits,
        1,
        "#[macro_use] mod macros; exports guard"
    );
    assert_eq!(
        finding(lib_m, "root_quiet", "quiet").hidden_exits,
        0,
        "mod private_defs; has no #[macro_use]"
    );
    assert_eq!(
        finding(lib_m, "root_quiet", "pathed_exit").hidden_exits,
        1,
        "#[path] module file is found and its #[macro_use] definitions exported"
    );
    assert_eq!(
        finding(file(&m, "src/user.rs"), "user_fn", "guard").hidden_exits,
        1,
        "a module declared after the #[macro_use] mod inherits guard"
    );
    assert_eq!(
        finding(file(&m, "src/user/deep.rs"), "deep_fn", "guard").hidden_exits,
        1,
        "mod deep; in non-mod-rs user.rs resolves to user/deep.rs"
    );
    assert_eq!(
        finding(file(&m, "src/orphan.rs"), "orphan_fn", "guard").hidden_exits,
        0,
        "a file no module declares does not see the crate's macros"
    );
    assert_eq!(
        finding(file(&m, "src/bin/tool.rs"), "bin_fn", "guard").hidden_exits,
        0,
        "a binary target is a separate crate"
    );
    assert_eq!(m.ambiguous_macros, 0);
}

#[test]
fn test_cross_file_resolution_without_cargo_context() {
    // No Cargo.toml: every file that no other file declares is a root. `caller.rs` sorts
    // before `lib.rs` but is declared by it, so it is walked through lib.rs's `mod` items
    // (inheriting `guard`) rather than as a root of its own.
    let dir = write_tree(&[
        ("lib.rs", "#[macro_use]\nmod helper;\nmod caller;\n"),
        (
            "helper.rs",
            "macro_rules! guard { () => { return Err(()); }; }\n",
        ),
        (
            "caller.rs",
            "fn caller_fn() -> Result<(), ()> { guard!(); Ok(()) }\n",
        ),
    ]);
    let paths: Vec<String> = ["caller.rs", "helper.rs", "lib.rs"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let m = analyze_paths_with_config(&paths, dir.path(), &AssuranceConfig::default());
    assert_eq!(
        finding(file(&m, "caller.rs"), "caller_fn", "guard").hidden_exits,
        1
    );
}

#[test]
fn test_out_of_line_test_module_is_test_code() {
    let dir = write_tree(&[
        ("Cargo.toml", "[package]\nname = \"fixture\"\n"),
        (
            "src/lib.rs",
            "fn prod() { println!(\"x\"); }\n#[cfg(test)]\n#[path = \"lib_tests.rs\"]\nmod sidecar;\n",
        ),
        ("src/lib_tests.rs", "fn helper() { custom!(); }\n"),
    ]);
    let paths: Vec<String> = ["src/lib.rs", "src/lib_tests.rs"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let m = analyze_paths_with_config(&paths, dir.path(), &AssuranceConfig::default());
    assert_eq!(
        m.total_functions, 1,
        "a #[cfg(test)] mod x; file is test code like an inline one"
    );
    assert!(m.per_file.iter().all(|f| f.path != "src/lib_tests.rs"));
}

#[test]
fn test_pre_he1038_record_deserialises_with_defaults() {
    // The MOEM record shape before HE1038: no hidden_exits / argument_exits /
    // ambiguous_macros aggregates, no argument_exits / ambiguous on findings, and the
    // retired `domain_declarative` category.
    let old = r#"{
        "total_functions": 1, "total_macros": 1, "standard_macros": 0, "custom_macros": 1,
        "hidden_exit_macros": 0, "mean_moem": 0.5, "max_moem": 0.5,
        "per_file": [{
            "path": "a.rs", "total_functions": 1, "total_macros": 1, "standard_macros": 0,
            "custom_macros": 1, "hidden_exit_macros": 0, "mean_moem": 0.5, "max_moem": 0.5,
            "functions": [{
                "path": "a.rs", "name": "f", "line": 1, "total_macros": 1,
                "standard_macros": 0, "custom_macros": 1, "hidden_exit_macros": 0, "moem": 0.5
            }],
            "findings": [{
                "path": "a.rs", "line": 2, "fn_name": "f", "macro_name": "tracing::info",
                "category": "domain_declarative", "token_count": 1, "hidden_exits": 0,
                "opacity_weight": 1.0, "detail": "d"
            }]
        }],
        "hotspots": [{
            "path": "a.rs", "name": "f", "line": 1, "total_macros": 1,
            "standard_macros": 0, "custom_macros": 1, "hidden_exit_macros": 0, "moem": 0.5
        }]
    }"#;
    let parsed: Result<MacroOpacityMetrics, _> = serde_json::from_str(old);
    assert!(
        parsed.is_ok(),
        "pre-HE1038 record must deserialise: {:?}",
        parsed.err()
    );
    let m = parsed.unwrap();
    assert_eq!(
        (m.hidden_exits, m.argument_exits, m.ambiguous_macros),
        (0, 0, 0)
    );
    let f = &m.per_file[0];
    assert_eq!(
        (f.hidden_exits, f.argument_exits, f.ambiguous_macros),
        (0, 0, 0)
    );
    let func = &f.functions[0];
    assert_eq!(
        (
            func.hidden_exits,
            func.argument_exits,
            func.ambiguous_macros
        ),
        (0, 0, 0)
    );
    let finding = &f.findings[0];
    assert_eq!(finding.argument_exits, 0);
    assert!(!finding.ambiguous);
    assert_eq!(finding.category, MacroCategory::ProceduralOrCustom);
}

#[test]
fn test_current_record_round_trips() {
    let src = r#"
        macro_rules! guard { () => { return Err(()); }; }
        fn run(x: Result<(), ()>) -> Result<(), ()> {
            guard!();
            custom!(x?);
            Ok(())
        }
    "#;
    let file_m = analyze_source("a.rs", src).unwrap();
    let m = MacroOpacityMetrics {
        total_functions: file_m.total_functions,
        hidden_exits: file_m.hidden_exits,
        argument_exits: file_m.argument_exits,
        per_file: vec![file_m],
        ..Default::default()
    };
    assert_eq!((m.hidden_exits, m.argument_exits), (1, 1));
    let json = serde_json::to_string(&m).unwrap();
    let back: Result<MacroOpacityMetrics, _> = serde_json::from_str(&json);
    assert!(
        back.is_ok(),
        "current record must round-trip: {:?}",
        back.err()
    );
    assert_eq!(back.unwrap(), m);
}

#[test]
fn test_same_named_macros_scope_resolution_and_ambiguity() {
    // Restores the intent of the pre-HE1038-round-2 test of this name under the scoping
    // model: same-named macros in two unrelated modules (here, module files) do not
    // contaminate each other or a third module, and nothing is ambiguous.
    let dir = write_tree(&[
        ("Cargo.toml", "[package]\nname = \"fixture\"\n"),
        ("src/lib.rs", "mod file_b;\nmod file_a;\nmod file_c;\n"),
        (
            "src/file_a.rs",
            "macro_rules! same { () => { return Err(()); }; }\nfn run_a() -> Result<(), ()> { same!(); Ok(()) }\n",
        ),
        (
            "src/file_b.rs",
            "macro_rules! same { () => { let _x = 1; }; }\nfn run_b() -> Result<(), ()> { same!(); Ok(()) }\n",
        ),
        ("src/file_c.rs", "fn run_c() -> Result<(), ()> { same!(); Ok(()) }\n"),
    ]);
    let paths: Vec<String> = [
        "src/lib.rs",
        "src/file_a.rs",
        "src/file_b.rs",
        "src/file_c.rs",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let m = analyze_paths_with_config(&paths, dir.path(), &AssuranceConfig::default());
    assert_eq!(
        finding(file(&m, "src/file_a.rs"), "run_a", "same").hidden_exits,
        1
    );
    assert_eq!(
        finding(file(&m, "src/file_b.rs"), "run_b", "same").hidden_exits,
        0
    );
    let c = finding(file(&m, "src/file_c.rs"), "run_c", "same");
    assert_eq!(
        c.hidden_exits, 0,
        "file_c sees neither sibling module's private `same`"
    );
    assert!(!c.ambiguous);
    assert_eq!(m.ambiguous_macros, 0);
}

#[test]
fn test_qualified_catalogue_matches_full_path_only() {
    let src = r#"
        fn run() -> Result<(), ()> {
            foo::bail!("x");
            anyhow::bail!("x");
            bail!("x");
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "run", "foo::bail").hidden_exits,
        0,
        "a qualified call matches the catalogue only by its full path"
    );
    assert_eq!(finding(&m, "run", "anyhow::bail").hidden_exits, 1);
    assert_eq!(finding(&m, "run", "bail").hidden_exits, 1);
}

// --- transitive exits ---------------------------------------------------

#[test]
fn test_transitive_exits_through_local_chain_to_catalogue() {
    let src = r#"
        macro_rules! failing {
            () => { anyhow::bail!("failed"); };
        }
        macro_rules! chain {
            () => { failing!(); };
        }

        fn run() -> anyhow::Result<()> {
            chain!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let f = finding(&m, "run", "chain");
    assert_eq!(
        f.hidden_exits, 1,
        "chain! -> failing! -> anyhow::bail! inherits the catalogue exit"
    );
}

#[test]
fn test_mutually_recursive_macros_count_each_exit_once() {
    // `ping` is defined before `pong`, so `pong!` is only resolvable at the call site
    // (mixed-site hygiene), where both are in scope.
    let src = r#"
        macro_rules! ping {
            () => { pong!(); return Err(()); };
        }
        macro_rules! pong {
            () => { ping!(); let _v = f()?; };
        }

        fn run() -> Result<(), ()> {
            ping!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "run", "ping").hidden_exits,
        2,
        "ping's return plus pong's `?`, the cycle back to ping counted once"
    );
}

#[test]
fn test_callee_loop_exits_contained_by_transcriber_loop() {
    let src = r#"
        macro_rules! stop {
            () => { break; };
        }
        macro_rules! looper {
            () => { loop { stop!(); } };
        }

        fn run() {
            for _ in 0..3 {
                stop!();
                looper!();
            }
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(finding(&m, "run", "stop").hidden_exits, 1);
    assert_eq!(
        finding(&m, "run", "looper").hidden_exits,
        0,
        "stop!'s break exits looper's own loop, not the caller's"
    );
}

#[test]
fn test_invocation_nested_in_arguments_is_recorded() {
    let src = r#"
        fn run(x: Result<i32, ()>) -> anyhow::Result<()> {
            println!("{}", anyhow::bail!("x"));
            let _v = vec![wrap!(x?)];
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        m.hidden_exits, 1,
        "bail! inside println!'s arguments is recorded as an invocation"
    );
    assert_eq!(finding(&m, "run", "anyhow::bail").hidden_exits, 1);
    assert_eq!(finding(&m, "run", "println").hidden_exits, 0);
    assert_eq!(finding(&m, "run", "wrap").argument_exits, 1);
    assert_eq!(
        finding(&m, "run", "vec").argument_exits,
        0,
        "the `?` belongs to the nested wrap! call, counted once"
    );
}

#[test]
fn test_dollar_crate_resolves_in_defining_crate() {
    let lib = r#"
        #[macro_export]
        macro_rules! inner { () => { return Err(()); }; }
        #[macro_export]
        macro_rules! outer { () => { $crate::inner!(); }; }
    "#;
    // The test crate has its own quiet `inner`, textual and exported: `$crate` must
    // still mean the library.
    let it = r#"
        #[macro_export]
        macro_rules! inner { () => { let _quiet = 0; }; }
        fn it_fn() -> Result<(), ()> {
            my_pkg::outer!();
            Ok(())
        }
    "#;
    let dir = write_tree(&[
        ("Cargo.toml", "[package]\nname = \"my-pkg\"\n"),
        ("src/lib.rs", lib),
        ("tests/it.rs", it),
    ]);
    let paths: Vec<String> = ["src/lib.rs", "tests/it.rs"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let m = analyze_paths_unfiltered(&paths, dir.path(), &AssuranceConfig::default());
    assert_eq!(
        finding(file(&m, "tests/it.rs"), "it_fn", "my_pkg::outer").hidden_exits,
        1,
        "$crate::inner! inside the library's outer! is the library's inner"
    );
}

// --- path re-exports and package names ------------------------------------

#[test]
fn test_path_reexport_of_local_macro() {
    let src = r#"
        mod util {
            macro_rules! m {
                () => { return Err(()); };
            }
            pub(crate) use m;
        }

        mod user {
            use crate::util::m;
            fn via_use() -> Result<(), ()> {
                m!();
                Ok(())
            }
            fn via_path() -> Result<(), ()> {
                crate::util::m!();
                Ok(())
            }
        }

        fn via_relative() -> Result<(), ()> {
            util::m!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(finding(&m, "via_path", "crate::util::m").hidden_exits, 1);
    assert_eq!(finding(&m, "via_use", "m").hidden_exits, 1);
    assert_eq!(finding(&m, "via_relative", "util::m").hidden_exits, 1);
}

#[test]
fn test_package_name_path_from_sibling_target() {
    let lib = "#[macro_export]\nmacro_rules! exp { () => { return Err(()); }; }\n";
    let it = r#"
        use my_pkg::exp;
        fn via_path() -> Result<(), ()> {
            my_pkg::exp!();
            Ok(())
        }
        fn via_use() -> Result<(), ()> {
            exp!();
            Ok(())
        }
    "#;
    let bin = "fn bin_fn() -> Result<(), ()> { ::my_pkg::exp!(); Ok(()) }\n";
    let dir = write_tree(&[
        ("Cargo.toml", "[package]\nname = \"my-pkg\"\n"),
        ("src/lib.rs", lib),
        ("tests/it.rs", it),
        ("src/bin/tool.rs", bin),
    ]);
    let paths: Vec<String> = ["src/lib.rs", "tests/it.rs", "src/bin/tool.rs"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let m = analyze_paths_unfiltered(&paths, dir.path(), &AssuranceConfig::default());
    let it_m = file(&m, "tests/it.rs");
    assert_eq!(
        finding(it_m, "via_path", "my_pkg::exp").hidden_exits,
        1,
        "`my-pkg` is addressed as `my_pkg`"
    );
    assert_eq!(finding(it_m, "via_use", "exp").hidden_exits, 1);
    assert_eq!(
        finding(file(&m, "src/bin/tool.rs"), "bin_fn", "my_pkg::exp").hidden_exits,
        1
    );
}

// --- closures and cfg ------------------------------------------------------

#[test]
fn test_braceless_closure_exits_do_not_escape() {
    let src = r#"
        macro_rules! bare_return {
            () => { let _f = || return Err(()); };
        }
        macro_rules! bare_try {
            () => { let _g = move |x: Result<i32, ()>| x?; };
        }
        macro_rules! nested_block {
            () => {
                let _h = |x: Option<i32>| match x {
                    Some(v) => { if v > 0 { return v; } v }
                    None => return 0,
                };
            };
        }
        macro_rules! after_closure {
            () => { let _f = || 1; return Err(()); };
        }

        fn run() -> Result<(), ()> {
            bare_return!();
            bare_try!();
            nested_block!();
            after_closure!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "run", "bare_return").hidden_exits,
        0,
        "|| return … stays in the closure"
    );
    assert_eq!(
        finding(&m, "run", "bare_try").hidden_exits,
        0,
        "move |x| x? stays in the closure"
    );
    assert_eq!(
        finding(&m, "run", "nested_block").hidden_exits,
        0,
        "a braceless body containing blocks stays in the closure"
    );
    assert_eq!(
        finding(&m, "run", "after_closure").hidden_exits,
        1,
        "the return after the closure's `;` escapes"
    );
}

#[test]
fn test_cfg_alternatives_take_maximum() {
    let src = r#"
        #[cfg(feature = "strict")]
        macro_rules! check {
            () => { return Err(()); };
        }
        #[cfg(not(feature = "strict"))]
        macro_rules! check {
            () => { let _ok = 0; };
        }

        mod a {
            #[cfg(unix)]
            #[macro_export]
            macro_rules! plat { () => { return Err(()); }; }
        }
        mod b {
            #[cfg(not(unix))]
            #[macro_export]
            macro_rules! plat { () => { let _ok = 0; }; }
        }

        fn run() -> Result<(), ()> {
            check!();
            crate::plat!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let textual = finding(&m, "run", "check");
    assert_eq!(
        textual.hidden_exits, 1,
        "maximum over the #[cfg] alternatives"
    );
    assert!(!textual.ambiguous);
    assert!(
        textual.detail.contains("cfg-dependent"),
        "{}",
        textual.detail
    );
    let exported = finding(&m, "run", "crate::plat");
    assert!(
        !exported.ambiguous,
        "cfg-gated exports are alternatives, not ambiguity"
    );
    assert_eq!(exported.hidden_exits, 1);
    assert!(
        exported.detail.contains("cfg-dependent"),
        "{}",
        exported.detail
    );
}

// --- round 3: patterns, token-quoting macros, alias hops --------------------

#[test]
fn test_match_arm_leading_vert_is_not_a_closure() {
    let src = r#"
        macro_rules! arms {
            () => { match 1 { | 1 => return Err(()), | 2 => return Err(()), _ => () } };
        }
        macro_rules! looped {
            () => { loop { match 1 { | 1 => break, _ => continue } } };
        }

        fn run() -> Result<(), ()> {
            arms!();
            looped!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "run", "arms").hidden_exits,
        2,
        "a leading `|` in a match arm is a pattern, not a closure"
    );
    assert_eq!(
        finding(&m, "run", "looped").hidden_exits,
        0,
        "arm bodies inside a transcriber loop stay in that loop"
    );
}

#[test]
fn test_match_alternatives_beside_real_closure() {
    let src = r#"
        macro_rules! alt {
            ($x:expr) => {
                match $x {
                    None => (),
                    | Some(1) | Some(2) => {
                        let _f = || return 0;
                        return Err(());
                    }
                    Some(_) => (),
                }
            };
        }

        fn run(o: Option<i32>) -> Result<(), ()> {
            alt!(o);
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "run", "alt").hidden_exits,
        1,
        "only the closure's return is contained; the arm's own return escapes"
    );
}

#[test]
fn test_nested_match_inside_closure_stays_contained() {
    let src = r#"
        macro_rules! inner_match {
            () => {
                let _f = |x: Option<i32>| { match x { | Some(v) => return v, | None => return 0 } };
                let _g = |x: Option<i32>| match x { | Some(v) => v?, | None => return 0 };
                let _h = |(a | b): (i32, i32)| return a;
                return Err(());
            };
        }

        fn run() -> Result<(), ()> {
            inner_match!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "run", "inner_match").hidden_exits,
        1,
        "match arms inside closures stay in the closure; only the final return escapes"
    );
}

#[test]
fn test_let_or_patterns_are_patterns() {
    let src = r#"
        macro_rules! lets {
            ($o:expr) => {
                if let | Some(1) | Some(2) = $o { return Err(()); }
                while let | Some(_) = $o { break; }
                let (Some(_) | None) = $o else { return Err(()); };
            };
        }

        fn run(o: Option<i32>) -> Result<(), ()> {
            lets!(o);
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "run", "lets").hidden_exits,
        2,
        "the if-let and let-else returns escape; the while-let break stays in its loop"
    );
}

#[test]
fn test_token_quoting_macros_hold_no_invocations_or_exits() {
    let src = r#"
        fn gen(x: Result<i32, ()>) {
            let _a = quote! { bail!("x"); let y = f()?; };
            let _b = stringify!(bail!("x"), x?);
            let _c = quote::quote! { anyhow::bail!("x") };
            let _d = std::stringify!(bail!("x"));
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        m.total_macros, 4,
        "no invocation inside a token-quoting macro's arguments is recorded"
    );
    assert_eq!(m.argument_exits, 0, "a `?` quoted as tokens is not a try");
    assert_eq!(m.hidden_exits, 0);
}

#[test]
fn test_configured_token_quoting_macro() {
    let src = r#"
        fn gen(x: Result<i32, ()>) {
            let _t = my_dsl! { bail!("x"); x? };
        }
    "#;
    let default = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        default.total_macros, 2,
        "unconfigured, my_dsl!'s bail! is an invocation"
    );
    let mut cfg = AssuranceConfig::default();
    cfg.token_quoting_macros.push("my_dsl".to_string());
    let m = analyze_source_with_config("test.rs", src, &cfg).unwrap();
    assert_eq!(
        m.total_macros, 1,
        "configured as token-quoting, its arguments are not code"
    );
    assert_eq!(m.argument_exits, 0);
    assert_eq!(m.hidden_exits, 0);
}

#[test]
fn test_format_arguments_are_still_scanned() {
    let src = r#"
        fn run() -> anyhow::Result<()> {
            let _s = format!("{}", bail!("x"));
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        m.hidden_exits, 1,
        "format! evaluates its arguments, so the nested bail! is an invocation"
    );
    assert_eq!(finding(&m, "run", "bail").hidden_exits, 1);
}

#[test]
fn test_token_quoting_macro_inside_transcriber() {
    let src = r#"
        macro_rules! show {
            ($e:expr) => {
                let _s = stringify!($e?);
                let _t = quote! { return bail!("x") };
            };
        }

        fn run() -> Result<(), ()> {
            show!(x);
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "run", "show").hidden_exits,
        0,
        "tokens quoted inside a transcriber are not exits or invocations"
    );
}

#[test]
fn test_path_reexport_through_alias_hops() {
    let src = r#"
        mod a {
            macro_rules! m { () => { return Err(()) } }
            pub(crate) use m;
        }
        mod b {
            pub(crate) use crate::a::m as n;
        }
        mod c {
            pub(crate) use crate::b::n as o;
        }

        fn one_hop() -> Result<(), ()> {
            crate::b::n!();
            Ok(())
        }
        fn two_hops() -> Result<(), ()> {
            crate::c::o!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "one_hop", "crate::b::n").hidden_exits,
        1,
        "b's `use crate::a::m as n` is an alias to a's re-export"
    );
    assert_eq!(
        finding(&m, "two_hops", "crate::c::o").hidden_exits,
        1,
        "c's alias of b's alias reaches a's definition"
    );
}

// --- round 4: a local definition beats the token-quoting list in transcribers ---

#[test]
fn test_local_quote_reached_through_wrapper() {
    let src = r#"
        macro_rules! quote {
            ($e:expr) => { $e? };
        }
        macro_rules! wrapper {
            () => { quote!(get()) };
        }

        fn direct() -> Result<(), ()> {
            quote!(get());
            Ok(())
        }
        fn wrapped() -> Result<(), ()> {
            wrapper!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(finding(&m, "direct", "quote").hidden_exits, 1);
    assert_eq!(
        finding(&m, "wrapped", "wrapper").hidden_exits,
        1,
        "wrapper's quote! resolves to the local exiting quote, not the quoting macro"
    );
}

#[test]
fn test_local_stringify_reached_through_wrapper() {
    let src = r#"
        macro_rules! stringify {
            ($($t:tt)*) => { return Err(()) };
        }
        macro_rules! show {
            () => { stringify!(get()?) };
        }

        fn shown() -> Result<(), ()> {
            show!();
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(
        finding(&m, "shown", "show").hidden_exits,
        2,
        "the local stringify's return, plus the `?` in its arguments, which are code for it"
    );
}

// --- transparent declarative data constructor macros ----------------------
//
// Mutation check: reverting the `is_transparent_data_macro` branch in `classify_macro`
// causes `test_transparent_json_and_serde_json_zero_opacity`,
// `test_transparent_data_collection_constructors_argument_exits_and_nested_calls`,
// `test_local_json_macro_shadows_transparent_data_catalogue`, and
// `test_exiting_catalogue_beats_transparent_data_catalogue_and_custom_toml_config` to fail
// because external `json!` / `serde_json::json!` / `hashmap!` fall back to
// `MacroCategory::ProceduralOrCustom` with `opacity_weight >= 0.5`.

#[test]
fn test_transparent_json_and_serde_json_zero_opacity() {
    let src = r#"
        fn build_payload(id: &str, count: usize) -> serde_json::Value {
            let inner = json!({
                "id": id,
                "count": count,
                "tags": ["a", "b", "c"],
            });
            serde_json::json!({
                "status": "ok",
                "payload": inner,
            })
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    assert_eq!(m.total_functions, 1);
    assert_eq!(m.total_macros, 2);
    assert_eq!(m.standard_macros, 2);
    assert_eq!(m.custom_macros, 0);
    assert_eq!(m.hidden_exit_macros, 0);
    assert_eq!(m.hidden_exits, 0);
    assert_eq!(m.argument_exits, 0);
    assert_eq!(m.functions[0].moem, 0.0);
    assert_eq!(m.mean_moem, 0.0);
    assert_eq!(m.max_moem, 0.0);

    let bare = finding(&m, "build_payload", "json");
    assert_eq!(bare.category, MacroCategory::StandardLibrary);
    assert_eq!(bare.opacity_weight, 0.0);
    assert_eq!(bare.hidden_exits, 0);
    assert!(
        bare.detail.contains("transparent data macro"),
        "{}",
        bare.detail
    );

    let qualified = finding(&m, "build_payload", "serde_json::json");
    assert_eq!(qualified.category, MacroCategory::StandardLibrary);
    assert_eq!(qualified.opacity_weight, 0.0);
    assert_eq!(qualified.hidden_exits, 0);
    assert!(
        qualified.detail.contains("transparent data macro"),
        "{}",
        qualified.detail
    );
}

#[test]
fn test_transparent_data_collection_constructors_argument_exits_and_nested_calls() {
    let src = r#"
        fn build_collections(x: Result<i32, ()>) -> anyhow::Result<()> {
            let _m1 = hashmap! { "a" => 1, "b" => 2 };
            let _m2 = maplit::btreemap! { "k" => 3 };
            let _m3 = indexmap::indexmap! { "k" => 4 };
            let _v1 = smallvec::smallvec![1, 2, 3];
            let _p1 = rusqlite::params![1, 2];
            let _t1 = toml::toml! { key = "value" };
            let _d1 = bson::doc! { "k": "v" };
            let _s1 = indoc::indoc! { "hello\nworld" };
            let _j_try = json!({ "val": x? });
            let _j_nested = serde_json::json!({ "err": anyhow::bail!("boom") });
            Ok(())
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    // 10 transparent data macros + 1 nested `anyhow::bail!`
    assert_eq!(m.total_macros, 11);
    assert_eq!(m.standard_macros, 10);
    assert_eq!(m.custom_macros, 1);
    assert_eq!(m.hidden_exit_macros, 1);
    assert_eq!(m.hidden_exits, 1);
    assert_eq!(m.argument_exits, 1);

    for name in [
        "hashmap",
        "maplit::btreemap",
        "indexmap::indexmap",
        "smallvec::smallvec",
        "rusqlite::params",
        "toml::toml",
        "bson::doc",
        "indoc::indoc",
        "json",
        "serde_json::json",
    ] {
        let f = finding(&m, "build_collections", name);
        assert_eq!(
            f.category,
            MacroCategory::StandardLibrary,
            "`{name}!` must be classified as transparent StandardLibrary"
        );
        assert_eq!(
            f.opacity_weight, 0.0,
            "`{name}!` must have 0.0 opacity weight"
        );
        assert_eq!(f.hidden_exits, 0, "`{name}!` must have 0 hidden exits");
    }

    assert_eq!(
        finding(&m, "build_collections", "json").argument_exits,
        1,
        "`json!({{ \"val\": x? }})` must still count its visible `?` argument exit"
    );
    let nested_bail = finding(&m, "build_collections", "anyhow::bail");
    assert_eq!(nested_bail.category, MacroCategory::ProceduralOrCustom);
    assert_eq!(
        nested_bail.hidden_exits, 1,
        "nested `anyhow::bail!` inside `serde_json::json!` arguments must still be recorded"
    );
}

#[test]
fn test_local_json_macro_shadows_transparent_data_catalogue() {
    let src = r#"
        macro_rules! json {
            ($($t:tt)*) => { return Err(()); };
        }

        fn local_shadow() -> Result<(), ()> {
            json!({ "k": 1 });
            Ok(())
        }

        fn qualified_external() -> serde_json::Value {
            serde_json::json!({ "k": 1 })
        }
    "#;
    let m = analyze_source("test.rs", src).unwrap();
    let local = finding(&m, "local_shadow", "json");
    assert_eq!(
        local.category,
        MacroCategory::ProceduralOrCustom,
        "a local `macro_rules! json` in scope beats the transparent data catalogue"
    );
    assert_eq!(local.hidden_exits, 1);
    assert!(local.opacity_weight >= 2.5);

    let ext = finding(&m, "qualified_external", "serde_json::json");
    assert_eq!(ext.category, MacroCategory::StandardLibrary);
    assert_eq!(ext.hidden_exits, 0);
    assert_eq!(ext.opacity_weight, 0.0);
}

#[test]
fn test_exiting_catalogue_beats_transparent_data_catalogue_and_custom_toml_config() {
    let src = r#"
        fn custom_cfg() -> Result<(), ()> {
            my_data!(1, 2, 3);
            pkg::row!("a", "b");
            other::row!("a", "b");
            json!({ "exits_when_configured": true });
            Ok(())
        }
    "#;
    let cfg = AssuranceConfig {
        exiting_macros: vec!["json".to_string()],
        transparent_data_macros: vec![
            "json".to_string(),
            "my_data".to_string(),
            "pkg::row".to_string(),
        ],
        ..AssuranceConfig::default()
    };
    let m = analyze_source_with_config("test.rs", src, &cfg).unwrap();

    let my_data = finding(&m, "custom_cfg", "my_data");
    assert_eq!(my_data.category, MacroCategory::StandardLibrary);
    assert_eq!(my_data.opacity_weight, 0.0);

    let pkg_row = finding(&m, "custom_cfg", "pkg::row");
    assert_eq!(pkg_row.category, MacroCategory::StandardLibrary);
    assert_eq!(pkg_row.opacity_weight, 0.0);

    let other_row = finding(&m, "custom_cfg", "other::row");
    assert_eq!(
        other_row.category,
        MacroCategory::ProceduralOrCustom,
        "a qualified entry in transparent_data_macros matches only its full path"
    );
    assert!(other_row.opacity_weight >= 0.5);

    let exiting_json = finding(&m, "custom_cfg", "json");
    assert_eq!(
        exiting_json.category,
        MacroCategory::ProceduralOrCustom,
        "explicit exiting_macros catalogue beats transparent_data_macros"
    );
    assert_eq!(exiting_json.hidden_exits, 1);
}
