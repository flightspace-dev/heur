use super::*;

#[test]
fn warning_and_advisory_totals_have_independent_coverage() {
    let findings = GUARD_HAZARD_LINTS
        .iter()
        .map(|lint| GuardHazardFinding {
            path: "a.rs".into(),
            line: 1,
            fn_name: "f".into(),
            lint: (*lint).into(),
            severity: match_target_lint(lint).unwrap().1,
        })
        .collect();
    let mut metrics = GuardHazardsMetrics {
        findings,
        ..Default::default()
    };
    let enabled: Vec<_> = GUARD_HAZARD_LINTS.iter().map(|s| (*s).to_owned()).collect();
    metrics.verify(Some(&enabled));
    assert_eq!(metrics.total_active, 2);
    assert_eq!(metrics.total_advisory, 2);
    assert_eq!(metrics.findings.len(), 4);
    let json = serde_json::to_value(&metrics).unwrap();
    assert_eq!(json["total_active"], 2);
    assert_eq!(json["total_advisory"], 2);

    metrics.verify(Some(&enabled[..2]));
    assert_eq!(metrics.total_active, 2);
    assert_eq!(metrics.total_advisory, Count::UNVERIFIED);
    let json = serde_json::to_value(&metrics).unwrap();
    assert_eq!(json["total_advisory"], "unverified");
    metrics.verify(Some(&enabled[2..]));
    assert_eq!(metrics.total_active, Count::UNVERIFIED);
    assert_eq!(metrics.total_advisory, 2);
    metrics.verify(Some(&enabled[..1]));
    assert_eq!(metrics.total_active, Count::UNVERIFIED);
    assert_eq!(metrics.total_advisory, Count::UNVERIFIED);
    metrics.verify(None);
    assert_eq!(metrics.total_active, Count::UNVERIFIED);
    assert_eq!(metrics.total_advisory, Count::UNVERIFIED);
}

#[test]
fn enabled_zeroes_and_old_artifacts_are_distinguishable() {
    let mut metrics = GuardHazardsMetrics::default();
    let enabled: Vec<_> = GUARD_HAZARD_LINTS.iter().map(|s| (*s).to_owned()).collect();
    metrics.verify(Some(&enabled));
    assert_eq!(metrics.total_active, 0);
    assert_eq!(metrics.total_advisory, 0);
    assert!(metrics.is_empty());
    let mut json = serde_json::to_value(&metrics).unwrap();
    json.as_object_mut().unwrap().remove("total_advisory");
    let old: GuardHazardsMetrics = serde_json::from_value(json).unwrap();
    assert_eq!(old.total_advisory, Count::UNVERIFIED);
    metrics.findings.push(GuardHazardFinding {
        path: "a.rs".into(),
        line: 1,
        fn_name: "f".into(),
        lint: LINT_SIGNIFICANT_DROP_TIGHTENING.into(),
        severity: GuardHazardSeverity::Advisory,
    });
    metrics.verify(Some(&enabled));
    assert_eq!(metrics.total_active, 0);
    assert_eq!(metrics.total_advisory, 1);
    assert!(!metrics.is_empty());
}

#[test]
fn test_fixture_real_producer() {
    let fixture_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/guard_hazards");
    let fixture_root = fixture_root.as_path();
    let json_path = fixture_root.join("clippy_output.json");
    let json_content = std::fs::read_to_string(&json_path).expect("read fixture json");

    let findings = parse_clippy_diagnostics(&json_content, fixture_root);

    // Exactly the 2 active sites clippy reported
    assert_eq!(findings.len(), 2);

    let lock_finding = findings
        .iter()
        .find(|f| f.lint == LINT_AWAIT_HOLDING_LOCK)
        .expect("await_holding_lock finding");
    assert_eq!(lock_finding.fn_name, "holding_mutex_guard");
    assert_eq!(lock_finding.line, 18);
    assert_eq!(lock_finding.severity, GuardHazardSeverity::Warn);

    let refcell_finding = findings
        .iter()
        .find(|f| f.lint == LINT_AWAIT_HOLDING_REFCELL_REF)
        .expect("await_holding_refcell_ref finding");
    assert_eq!(refcell_finding.fn_name, "holding_refcell_ref");
    assert_eq!(refcell_finding.line, 25);
    assert_eq!(refcell_finding.severity, GuardHazardSeverity::Warn);

    // Test suppressions on the fixture source
    let src_path = fixture_root.join("src/lib.rs");
    let src_content = std::fs::read_to_string(&src_path).expect("read fixture src");
    let suppressions =
        scan_suppressions_in_source("src/lib.rs", &src_content).expect("scan suppressions");

    // The allowed function appears as 1 suppression with scope fn, and in no active count
    assert_eq!(suppressions.len(), 1);
    assert_eq!(suppressions[0].lint, LINT_AWAIT_HOLDING_LOCK);
    assert_eq!(suppressions[0].scope, SuppressionScope::Fn);
    assert_eq!(suppressions[0].line, 30);

    // Run full analyze_paths_with_config
    let config = AssuranceConfig {
        clippy_json: Some("clippy_output.json".to_string()),
        ..Default::default()
    };
    let metrics = analyze_paths_with_config(&["src/lib.rs".to_string()], fixture_root, &config)
        .expect("metrics computed");

    assert_eq!(metrics.total_active, Count::UNVERIFIED);
    assert_eq!(metrics.total_suppressed, 1);
    assert_eq!(metrics.active_counts.await_holding_lock, Count::UNVERIFIED);
    assert_eq!(
        metrics.active_counts.await_holding_refcell_ref,
        Count::UNVERIFIED
    );
    assert_eq!(
        metrics.active_counts.significant_drop_tightening,
        Count::UNVERIFIED
    );
    assert_eq!(
        metrics.active_counts.significant_drop_in_scrutinee,
        Count::UNVERIFIED
    );
    assert_eq!(metrics.suppressed_counts.await_holding_lock, 1);
    assert_eq!(metrics.suppressed_counts.await_holding_refcell_ref, 0);
}

#[test]
fn test_unrelated_clippy_lint_ignored() {
    let fixture_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/guard_hazards");
    let fixture_root = fixture_root.as_path();
    let json_path = fixture_root.join("clippy_output.json");
    let json_content = std::fs::read_to_string(&json_path).expect("read fixture json");

    // clippy_output.json contains clippy::needless_return
    assert!(json_content.contains("clippy::needless_return"));

    let findings = parse_clippy_diagnostics(&json_content, fixture_root);
    // None of the findings should be needless_return
    assert!(!findings.iter().any(|f| f.lint.contains("needless_return")));
    assert_eq!(findings.len(), 2);
}

#[test]
fn test_missing_input_metric_absent_not_zero() {
    let fixture_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/guard_hazards");
    let fixture_root = fixture_root.as_path();
    let config_no_json = AssuranceConfig::default();
    assert!(config_no_json.clippy_json.is_none());

    let result =
        analyze_paths_with_config(&["src/lib.rs".to_string()], fixture_root, &config_no_json);
    // Metric must be absent (None), not zero
    assert!(result.is_none());
}

#[test]
fn test_diagnostic_outside_any_function() {
    let fake_json = r#"
{"reason":"compiler-message","message":{"code":{"code":"clippy::significant_drop_in_scrutinee"},"spans":[{"file_name":"src/lib.rs","line_start":5,"is_primary":true}]}}
"#;
    let src = "const MY_CONST: usize = match 1 { _ => 2 };\n";
    let file = syn::parse_file(src).unwrap();
    let fn_name = find_enclosing_fn(&file, 5);
    assert_eq!(fn_name, "<item>");

    // Test parser with synthetic non-existent root
    let findings = parse_clippy_diagnostics(fake_json, Path::new("/nonexistent"));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].fn_name, "<item>");
    assert_eq!(findings[0].lint, LINT_SIGNIFICANT_DROP_IN_SCRUTINEE);
    assert_eq!(findings[0].severity, GuardHazardSeverity::Advisory);
}

#[test]
fn test_all_four_lints_and_severities() {
    let fake_json = r#"
{"reason":"compiler-message","message":{"code":{"code":"clippy::await_holding_lock"},"spans":[{"file_name":"a.rs","line_start":1,"is_primary":true}]}}
{"reason":"compiler-message","message":{"code":{"code":"clippy::await_holding_refcell_ref"},"spans":[{"file_name":"a.rs","line_start":2,"is_primary":true}]}}
{"reason":"compiler-message","message":{"code":{"code":"clippy::significant_drop_tightening"},"spans":[{"file_name":"a.rs","line_start":3,"is_primary":true}]}}
{"reason":"compiler-message","message":{"code":{"code":"clippy::significant_drop_in_scrutinee"},"spans":[{"file_name":"a.rs","line_start":4,"is_primary":true}]}}
"#;
    let findings = parse_clippy_diagnostics(fake_json, Path::new("/nonexistent"));
    assert_eq!(findings.len(), 4);

    assert_eq!(findings[0].lint, LINT_AWAIT_HOLDING_LOCK);
    assert_eq!(findings[0].severity, GuardHazardSeverity::Warn);

    assert_eq!(findings[1].lint, LINT_AWAIT_HOLDING_REFCELL_REF);
    assert_eq!(findings[1].severity, GuardHazardSeverity::Warn);

    assert_eq!(findings[2].lint, LINT_SIGNIFICANT_DROP_TIGHTENING);
    assert_eq!(findings[2].severity, GuardHazardSeverity::Advisory);

    assert_eq!(findings[3].lint, LINT_SIGNIFICANT_DROP_IN_SCRUTINEE);
    assert_eq!(findings[3].severity, GuardHazardSeverity::Advisory);
}

#[test]
fn test_suppression_scopes_mod_impl_file_fn() {
    let src = r#"
#![allow(clippy::await_holding_lock)]

#[allow(clippy::await_holding_refcell_ref)]
mod my_mod {
    #[allow(clippy::significant_drop_tightening)]
    impl MyType {
        #[allow(clippy::significant_drop_in_scrutinee)]
        fn my_method() {}
    }
}
"#;
    let supps = scan_suppressions_in_source("test.rs", src).unwrap();
    assert_eq!(supps.len(), 4);

    let file_supp = supps
        .iter()
        .find(|s| s.lint == LINT_AWAIT_HOLDING_LOCK)
        .unwrap();
    assert_eq!(file_supp.scope, SuppressionScope::File);

    let mod_supp = supps
        .iter()
        .find(|s| s.lint == LINT_AWAIT_HOLDING_REFCELL_REF)
        .unwrap();
    assert_eq!(mod_supp.scope, SuppressionScope::Mod);

    let impl_supp = supps
        .iter()
        .find(|s| s.lint == LINT_SIGNIFICANT_DROP_TIGHTENING)
        .unwrap();
    assert_eq!(impl_supp.scope, SuppressionScope::Impl);

    let fn_supp = supps
        .iter()
        .find(|s| s.lint == LINT_SIGNIFICANT_DROP_IN_SCRUTINEE)
        .unwrap();
    assert_eq!(fn_supp.scope, SuppressionScope::Fn);
}

#[test]
fn test_compound_allow_attributes() {
    let src = r#"
#[allow(clippy::await_holding_lock, clippy::significant_drop_tightening)]
fn compound() {}
"#;
    let supps = scan_suppressions_in_source("test.rs", src).unwrap();
    assert_eq!(supps.len(), 2);
    assert_eq!(supps[0].scope, SuppressionScope::Fn);
    assert_eq!(supps[1].scope, SuppressionScope::Fn);
    let lints: Vec<&str> = supps.iter().map(|s| s.lint.as_str()).collect();
    assert!(lints.contains(&LINT_AWAIT_HOLDING_LOCK));
    assert!(lints.contains(&LINT_SIGNIFICANT_DROP_TIGHTENING));
}

#[test]
fn test_duplicate_records_deduplicated() {
    let fake_json = r#"
{"reason":"compiler-message","message":{"code":{"code":"clippy::await_holding_lock"},"spans":[{"file_name":"a.rs","line_start":2,"column_start":5,"is_primary":true}]}}
{"reason":"compiler-message","message":{"code":{"code":"clippy::await_holding_lock"},"spans":[{"file_name":"a.rs","line_start":2,"column_start":5,"is_primary":true}]}}
"#;
    let findings = parse_clippy_diagnostics(fake_json, Path::new("/nonexistent"));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].lint, LINT_AWAIT_HOLDING_LOCK);
    assert_eq!(findings[0].line, 2);
}

#[test]
fn external_json_without_enablement_evidence_has_unverified_counts() {
    // Feed the API-hygiene-only Clippy JSON (reproducing the old README recipe that
    // omitted the four guard-hazard lints).
    let api_hygiene_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/api_hygiene");
    let api_hygiene_root = api_hygiene_root.as_path();
    let config = AssuranceConfig {
        clippy_json: Some("clippy_output.json".to_string()),
        ..Default::default()
    };
    let metrics = analyze_paths_with_config(&[], api_hygiene_root, &config)
        .expect("guard_hazards metrics returned");

    assert_eq!(
        metrics.missing_lints,
        vec![
            LINT_AWAIT_HOLDING_LOCK.to_string(),
            LINT_AWAIT_HOLDING_REFCELL_REF.to_string(),
            LINT_SIGNIFICANT_DROP_TIGHTENING.to_string(),
            LINT_SIGNIFICANT_DROP_IN_SCRUTINEE.to_string(),
        ]
    );
    assert!(metrics.warnings.is_empty());
    assert_eq!(metrics.total_active, Count::UNVERIFIED);
}
