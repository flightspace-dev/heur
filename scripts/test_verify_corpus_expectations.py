#!/usr/bin/env python3

import copy
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


def sample_ledger():
    """A minimal ObservationLedger v2 of the shape `heur scan --tier T0,T1 --semantic --format json` emits."""
    return {
        "schema_version": 2,
        "run_id": "run-sample",
        "generated_at": "2026-01-01T00:00:00Z",
        "comparability": {
            "schema_version": 2,
            "heur_version": "0.1.0",
            "heur_git_sha": "deadbeef1234",
            "lint_set_version": "0.1.0-v2",
            "feature_flags": [],
        },
        "tier_receipts": [
            {
                "tier": "t0",
                "state": {"state": "measured"},
                "files_measured": 2,
                "files_total": 2,
                "duration_ms": 4,
                "invocation_count": 0,
            },
            {
                "tier": "t1",
                "state": {"state": "measured"},
                "files_measured": 2,
                "files_total": 2,
                "duration_ms": 22,
                "invocation_count": 0,
            },
            {
                "tier": "t2",
                "state": {"state": "skipped", "reason": "tier_not_requested"},
                "files_measured": 0,
                "files_total": 0,
                "duration_ms": 0,
                "invocation_count": 0,
            },
        ],
        "findings": [
            {
                "finding": {
                    "lint": "clippy::unwrap_used",
                    "axis": "correctness",
                    "severity": "warn",
                },
                "detector_id": "clippy::unwrap_used",
                "evidence_grade": "external_ingested",
                "rule_revision": 1,
                "plane": {"plane": "invariant", "kind": "hazard"},
            }
        ],
        "suppressions": [
            {
                "path": "src/a.rs",
                "line": 12,
                "kind": "allow",
                "lint": "unused",
                "scope": "item",
                "is_hazard": False,
            },
            {
                "path": "src/b.rs",
                "line": 4,
                "kind": "allow",
                "lint": "clippy::all",
                "scope": "file",
                "is_hazard": True,
            },
        ],
        "per_file_sloc": {
            "src/a.rs": {"path": "src/a.rs", "sloc": 120, "crate_name": "sample"},
            "src/b.rs": {"path": "src/b.rs", "sloc": 80, "crate_name": "sample"},
        },
        "diagnostic_shape": {
            "file_loc_hotspots": 0,
            "fn_loc_hotspots": 1,
            "nesting_hotspots": 0,
            "fn_shapes": [
                {
                    "crate_name": "sample",
                    "path": "src/a.rs",
                    "line": 10,
                    "col": 0,
                    "fn_sloc": 85,
                    "nesting_depth": 3,
                    "cyclomatic": 7,
                    "param_count": 2,
                },
                {
                    "crate_name": "sample",
                    "path": "src/b.rs",
                    "line": 5,
                    "col": 0,
                    "fn_sloc": 20,
                    "nesting_depth": 1,
                    "cyclomatic": 2,
                    "param_count": 1,
                },
            ],
        },
        "metrics_snapshot": {
            "sloc_scanned": 200,
            "density": {
                "workspace": {
                    "allow_count": 2,
                    "expect_count": 0,
                    "unsafe_block_count": 1,
                    "unsafe_fn_count": 0,
                    "unsafe_file_count": 1,
                },
                "per_crate": {
                    "sample": {
                        "allow_count": 2,
                        "expect_count": 0,
                        "unsafe_block_count": 1,
                        "unsafe_fn_count": 0,
                        "unsafe_file_count": 1,
                    }
                },
            },
            "assurance": {
                "allocation_intensity": {
                    "total_functions": 2,
                    "total_allocs": 3,
                    "depth_0_allocs": 2,
                    "depth_1_allocs": 1,
                    "depth_2_plus_allocs": 0,
                    "mean_aiher": 2.5,
                    "max_aiher": 4.0,
                    "hotspots": [{"path": "src/a.rs", "line": 10}],
                    "per_file": [],
                },
                "contract_density": {
                    "total_functions": 2,
                    "total_assertions": 1,
                    "total_guards": 1,
                    "total_mutations": 2,
                    "total_typed_invariants": 0,
                    "min_idcd": 0.0,
                    "mean_idcd": 0.5,
                    "max_idcd": 1.0,
                },
                "error_swallowing": {
                    "total_functions": 2,
                    "total_error_sites": 2,
                    "handled_count": 2,
                    "acknowledged_count": 0,
                    "blind_default_count": 0,
                    "swallowed_count": 0,
                    "panic_count": 0,
                    "mean_espei": 0.0,
                    "max_espei": 0.0,
                },
                "global_state": {
                    "total_findings": 0,
                    "static_mut_count": 0,
                    "lock_count": 0,
                    "atomic_count": 0,
                    "cell_count": 0,
                    "thread_local_count": 0,
                    "pub_count": 0,
                    "pub_crate_count": 0,
                    "pub_super_count": 0,
                    "private_count": 0,
                    "unresolved": 0,
                },
                "loop_boundedness": {
                    "total_loops": 1,
                    "bounded_loops": 1,
                    "unbounded_loops": 0,
                    "mean_lbrir": 1.0,
                    "max_lbrir": 1.0,
                },
                "macro_opacity": {
                    "total_functions": 2,
                    "total_macros": 2,
                    "standard_macros": 2,
                    "custom_macros": 0,
                    "hidden_exit_macros": 0,
                    "argument_exits": 0,
                    "mean_moem": 0.0,
                    "max_moem": 0.0,
                },
            },
            "semantic": {
                "schema_version": 2,
                "enabled": True,
                "mode": "dual",
                "engines": ["lexical", "structural"],
                "unit_counts": {"files": 2, "functions": 2, "vocab_terms": 14},
                "corpus_stats": {
                    "discovered_files": 2,
                    "analyzed_files": 2,
                    "skipped_tests": 0,
                    "source_root": "workspace/sample",
                    "scope": "all-src",
                },
                "duplication_clusters": [
                    {"similarity": 0.9, "participants": [{}, {}, {}]},
                ],
                "concept_sprawl": [
                    {"score": 42.0, "entropy": 3.2, "distinct_concepts": 18, "function_count": 2},
                ],
                "structural_taxonomy": {
                    "schema_version": 1,
                    "total_violations": 0,
                    "files_with_violations": 0,
                    "coverage": {
                        "rule_source": "defaults",
                        "files_scanned": 2,
                        "unpoliced": ["src/a.rs", "src/b.rs"],
                        "per_rule": [
                            {
                                "rule": "cli_isolation",
                                "files_matched": 0,
                                "files_with_disallowed_imports": 0,
                            }
                        ],
                    },
                },
                "suppressed": [],
                "notes": [],
            },
        },
    }


SCRIPT = Path(__file__).with_name("verify_corpus_expectations.py")
SPEC = importlib.util.spec_from_file_location("verify_corpus_expectations", SCRIPT)
HARNESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)


class CorpusExpectationHarnessTests(unittest.TestCase):
    def test_semantic_projection_pins_deterministic_aggregates(self):
        ledger = sample_ledger()
        projected = HARNESS.extract_semantic(ledger["metrics_snapshot"])

        self.assertEqual(projected["schema_version"], 2)
        self.assertEqual(projected["mode"], "dual")
        self.assertEqual(projected["engines"], ["lexical", "structural"])
        self.assertEqual(projected["duplication"]["cluster_count"], 1)
        self.assertEqual(projected["duplication"]["participant_count"], 3)
        self.assertEqual(projected["sprawl"]["score"]["sorted_values"], [42.0])
        self.assertNotIn("source_root", projected["corpus_stats"])
        self.assertEqual(projected["structural_taxonomy"]["schema_version"], 1)
        self.assertEqual(projected["structural_taxonomy"]["coverage"]["unpoliced_count"], 2)
        self.assertNotIn("unpoliced", projected["structural_taxonomy"]["coverage"])

    def test_semantic_projection_rejects_embedding_output(self):
        for field, value in (
            ("embeddings", {"enabled": True, "status": "skipped_no_api_key"}),
            ("embedding_clusters", [{"participants": []}]),
        ):
            metrics = {
                "semantic": {
                    "schema_version": 2,
                    "enabled": True,
                    field: value,
                }
            }
            with self.assertRaisesRegex(RuntimeError, "embedding-derived output"):
                HARNESS.extract_semantic(metrics)

    def test_heur_env_vars_are_scrubbed(self):
        self.assertFalse(hasattr(HARNESS, "TUNING_ENV_VARS"))
        with mock.patch.dict(
            os.environ,
            {
                "HEUR_SOME_OVERRIDE": "1",
                "HEURISTIC_STRICT": "1",
                "RUSTC_WRAPPER": "sccache",
            },
            clear=False,
        ):
            env = HARNESS.sanitized_scan_env(Path("target/test-cargo"))
        self.assertNotIn("HEUR_SOME_OVERRIDE", env)
        self.assertNotIn("HEURISTIC_STRICT", env)
        self.assertEqual(env["HEUR_HIR_BIN"], "none")
        self.assertEqual(env["RUSTC_WRAPPER"], "")

    def test_detector_plane_wire_object_formatting_and_validation(self):
        self.assertEqual(
            HARNESS.format_detector_plane({"plane": "invariant", "kind": "hazard"}),
            "invariant/hazard",
        )
        self.assertEqual(
            HARNESS.format_detector_plane({"plane": "invariant", "kind": "anti_gaming"}),
            "invariant/anti_gaming",
        )
        self.assertEqual(
            HARNESS.format_detector_plane({"plane": "diagnostic_shape"}),
            "diagnostic_shape",
        )
        for bad in (
            "invariant",
            {},
            {"plane": ""},
            {"plane": "invariant"},
            {"plane": "invariant", "kind": ""},
            {"plane": "diagnostic_shape", "extra": 1},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    HARNESS.format_detector_plane(bad)

        ledger = sample_ledger()
        projected = HARNESS.extract(ledger, "test/sample", {"channel": "stable"})
        self.assertEqual(
            projected["observations"]["findings_by_plane"],
            {"invariant/hazard": 1},
        )

        bad_ledger = sample_ledger()
        bad_ledger["findings"][0]["plane"] = "invariant"
        with self.assertRaisesRegex(ValueError, "expected DetectorPlane JSON object"):
            HARNESS.extract(bad_ledger, "test/sample", {"channel": "stable"})

    def test_toolchain_commit_and_heur_git_sha_are_informational(self):
        expected = {
            "recorded_with": {
                "heur_git_sha": "aaaa1111",
                "toolchain": {
                    "channel": "stable",
                    "release": "1.85.0",
                    "commit-hash": "old",
                },
            }
        }
        actual = {
            "recorded_with": {
                "heur_git_sha": "bbbb2222",
                "toolchain": {
                    "channel": "stable",
                    "release": "1.86.0",
                    "commit-hash": "new",
                },
            }
        }
        self.assertEqual(HARNESS.expectation_differences(expected, actual), [])
        actual["recorded_with"]["toolchain"]["channel"] = "beta"
        self.assertEqual(len(HARNESS.expectation_differences(expected, actual)), 1)

    def test_commented_workspace_header_is_recognized(self):
        manifest = '[package]\nname = "x"\n\n[workspace] # standalone\n'
        self.assertTrue(HARNESS.has_workspace_table(manifest))

    def test_malformed_expectation_has_context(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "bad.json"
            path.write_text("{bad")
            with self.assertRaisesRegex(RuntimeError, "malformed expectation .*bad.json"):
                HARNESS.load_expectation(path)

    def test_schema_version_mismatch_rejected_in_extract_semantic(self):
        metrics = {
            "semantic": {
                "schema_version": 3,
                "enabled": True,
            }
        }
        with self.assertRaisesRegex(RuntimeError, "unsupported semantic schema_version 3"):
            HARNESS.extract_semantic(metrics)

    def test_schema_version_mismatch_rejected_in_extract(self):
        ledger = sample_ledger()
        ledger["schema_version"] = 3
        with self.assertRaisesRegex(RuntimeError, "unsupported ledger schema_version 3"):
            HARNESS.extract(ledger, "test/crate", {"channel": "stable"})

    def test_projection_output_satisfies_update_and_initial_recording_guards(self):
        ledger = sample_ledger()
        projected = HARNESS.extract(ledger, "test/sample", {"channel": "stable"})

        HARNESS.validate_update(projected)
        HARNESS.validate_initial_recording(projected, "test/sample")

        observations = projected["observations"]
        self.assertEqual(observations["ledger_schema_version"], 2)
        self.assertEqual(observations["files_analyzed_count"], 2)
        self.assertEqual(observations["finding_count"], 1)
        self.assertEqual(observations["findings_by_lint"], {"clippy::unwrap_used": 1})
        self.assertEqual(observations["findings_by_plane"], {"invariant/hazard": 1})
        self.assertEqual(observations["suppressions"]["total"], 2)
        self.assertEqual(observations["suppressions"]["hazard_count"], 1)
        self.assertEqual(observations["suppressions"]["non_hazard_count"], 1)
        self.assertEqual(observations["diagnostic_shape"]["function_count"], 2)
        self.assertNotIn("hotspots", observations["assurance"]["allocation_intensity"])
        self.assertNotIn("duration_ms", observations["tier_receipts"]["t0"])

    def test_absent_blocking_disclosure_projects_absent_not_zeroed(self):
        ledger = sample_ledger()
        self.assertNotIn("duplication_blocking", ledger["metrics_snapshot"]["semantic"])
        absent = HARNESS.extract(ledger, "test/sample", {"channel": "stable"})
        self.assertNotIn(
            "blocking",
            absent["observations"]["semantic"]["duplication"],
            "an absent disclosure must not be projected as a zeroed record",
        )

        ledger["metrics_snapshot"]["semantic"]["duplication_blocking"] = {
            "unit_count": 40,
            "unit_df_cap": 10,
            "oversized_postings": 0,
            "filtered_terms": [["boilerplate", 40]],
        }
        present = HARNESS.extract(ledger, "test/sample", {"channel": "stable"})
        blocking = present["observations"]["semantic"]["duplication"]["blocking"]
        self.assertEqual(blocking["unit_count"], 40)
        self.assertEqual(blocking["filtered_term_count"], 1)
        self.assertEqual(blocking["filtered_unit_df"]["max"], 40.0)

        del ledger["metrics_snapshot"]["semantic"]["duplication_blocking"]["unit_df_cap"]
        with self.assertRaisesRegex(KeyError, "unit_df_cap"):
            HARNESS.extract(ledger, "test/sample", {"channel": "stable"})

    def test_missing_required_tier_receipt_is_refused(self):
        ledger = sample_ledger()
        ledger["tier_receipts"] = [r for r in ledger["tier_receipts"] if r["tier"] != "t1"]
        with self.assertRaisesRegex(RuntimeError, "missing required tier 't1'"):
            HARNESS.extract(ledger, "test/sample", {"channel": "stable"})

    def test_update_rejects_empty_scan(self):
        projected = HARNESS.extract(sample_ledger(), "test/sample", {"channel": "stable"})
        projected["observations"]["sloc_scanned"] = 0
        with self.assertRaisesRegex(RuntimeError, "sloc_scanned must be > 0"):
            HARNESS.validate_update(projected)

    def test_each_envelope_version_is_checked_before_its_own_fields(self):
        projected = HARNESS.extract(sample_ledger(), "test/sample", {"channel": "stable"})
        projected["observations"]["ledger_schema_version"] = 99
        projected["observations"]["sloc_scanned"] = 0
        with self.assertRaisesRegex(RuntimeError, "unsupported ledger_schema_version 99"):
            HARNESS.validate_update(projected)

        projected = HARNESS.extract(sample_ledger(), "test/sample", {"channel": "stable"})
        projected["observations"]["semantic"]["schema_version"] = 99
        projected["observations"]["semantic"]["unit_counts"] = {"files": 0}
        with self.assertRaisesRegex(RuntimeError, "unsupported semantic schema_version 99"):
            HARNESS.validate_update(projected)

    def test_validate_coverage_transition_rejects_vanished_structural_field(self):
        expected = {"observations": {"sloc_scanned": 100, "files_analyzed_count": 2}}
        actual = {"observations": {"files_analyzed_count": 2}}
        with self.assertRaisesRegex(
            RuntimeError, r"projected field vanished: \$\.observations\.sloc_scanned"
        ):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

    def test_validate_coverage_transition_rejects_vanished_tier_receipt(self):
        expected = {
            "observations": {
                "tier_receipts": {
                    "t0": {"state": "measured", "files_measured": 2},
                    "t1": {"state": "measured", "files_measured": 2},
                }
            }
        }
        actual = {
            "observations": {
                "tier_receipts": {
                    "t0": {"state": "measured", "files_measured": 2},
                }
            }
        }
        with self.assertRaisesRegex(RuntimeError, r"tier receipt\(s\) vanished: t1"):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

    def test_validate_coverage_transition_rejects_list_collapse(self):
        expected = {"observations": {"diagnostic_shape": {"fn_sloc": {"sorted_values": [10, 20]}}}}
        actual = {"observations": {"diagnostic_shape": {"fn_sloc": {"sorted_values": []}}}}
        with self.assertRaisesRegex(RuntimeError, "projected list collapsed to empty"):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

    def test_validate_coverage_transition_rejects_coverage_count_drop_to_zero(self):
        expected = {"observations": {"diagnostic_shape": {"function_count": 9}}}
        actual = {"observations": {"diagnostic_shape": {"function_count": 0}}}
        with self.assertRaisesRegex(
            RuntimeError, r"coverage dropped to zero: \$\.observations\.diagnostic_shape\.function_count"
        ):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

    def test_validate_coverage_transition_allows_legitimate_zero_and_dynamic_omission(self):
        expected = {
            "observations": {
                "density": {"workspace": {"unsafe_block_count": 3}},
                "findings_by_lint": {"clippy::unwrap_used": 4, "clippy::expect_used": 2},
            }
        }
        actual = {
            "observations": {
                "density": {"workspace": {"unsafe_block_count": 0}},
                "findings_by_lint": {"clippy::unwrap_used": 4},
            }
        }
        HARNESS.validate_coverage_transition(expected, actual, "test/crate")

    def test_accept_vanished_allows_explicit_tier_or_list_removal(self):
        expected = {"observations": {"semantic": {"notes": ["note_a"]}}}
        actual = {"observations": {"semantic": {"notes": []}}}
        with self.assertRaisesRegex(RuntimeError, "projected list collapsed to empty"):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")
        HARNESS.ACCEPTED_VANISHED_USED.clear()
        HARNESS.validate_coverage_transition(
            expected,
            actual,
            "test/crate",
            accept_vanished=("$.observations.semantic.notes.length",),
        )
        self.assertIn("$.observations.semantic.notes.length", HARNESS.ACCEPTED_VANISHED_USED)

    def test_validate_initial_recording_enforces_completeness(self):
        projected = HARNESS.extract(sample_ledger(), "test/sample", {"channel": "stable"})
        bad = copy.deepcopy(projected)
        bad["observations"]["diagnostic_shape"]["fn_sloc"]["count"] = 0
        with self.assertRaisesRegex(RuntimeError, "does not match function_count"):
            HARNESS.validate_initial_recording(bad, "test/crate")

        bad_tier = copy.deepcopy(projected)
        bad_tier["observations"]["tier_receipts"]["t1"]["state"] = "skipped"
        with self.assertRaisesRegex(RuntimeError, "tier 't1' state is 'skipped'"):
            HARNESS.validate_initial_recording(bad_tier, "test/crate")

    def test_projection_fails_loudly_on_missing_required_field(self):
        cases = [
            ("similarity", lambda d: d["metrics_snapshot"]["semantic"]["duplication_clusters"][0].pop("similarity")),
            ("participants", lambda d: d["metrics_snapshot"]["semantic"]["duplication_clusters"][0].pop("participants")),
            ("score", lambda d: d["metrics_snapshot"]["semantic"]["concept_sprawl"][0].pop("score")),
            ("plane", lambda d: d["findings"][0].pop("plane")),
            ("sloc", lambda d: d["per_file_sloc"]["src/a.rs"].pop("sloc")),
        ]
        for field, mutator in cases:
            with self.subTest(field=field):
                ledger = sample_ledger()
                mutator(ledger)
                with self.assertRaisesRegex(KeyError, field):
                    HARNESS.extract(ledger, "test/sample", {"channel": "stable"})

    def test_update_rejects_unsupported_semantic_schema_version(self):
        projected = HARNESS.extract(sample_ledger(), "test/sample", {"channel": "stable"})
        projected["observations"]["semantic"]["schema_version"] = 3
        with self.assertRaisesRegex(RuntimeError, "unsupported semantic schema_version 3"):
            HARNESS.validate_update(projected)

    def test_validate_coverage_transition_rejects_histogram_collapse(self):
        expected = {
            "observations": {
                "suppressions": {
                    "total": 2,
                    "by_kind": {"allow": 2},
                    "by_scope": {"file": 1, "item": 1},
                }
            }
        }
        actual = {
            "observations": {
                "suppressions": {
                    "total": 2,
                    "by_kind": {"allow": 0},
                    "by_scope": {"file": 1, "item": 1},
                }
            }
        }
        with self.assertRaisesRegex(RuntimeError, "histogram collapsed to all-zeros"):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

    def test_validate_coverage_transition_rejects_partial_histogram_collapse(self):
        expected = {
            "observations": {
                "findings_by_lint": {"l1": 2, "l2": 3, "l3": 1, "l4": 5},
            }
        }
        actual = {
            "observations": {
                "findings_by_lint": {"l4": 5},
            }
        }
        with self.assertRaisesRegex(RuntimeError, "histogram partially collapsed"):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

    def test_validate_coverage_transition_rejects_dynamic_histogram_collapse(self):
        expected = {
            "observations": {
                "findings_by_plane": {
                    "invariant/hazard": 3,
                    "invariant/anti_gaming": 2,
                },
            }
        }
        actual = {
            "observations": {
                "findings_by_plane": {},
            }
        }
        with self.assertRaisesRegex(RuntimeError, "histogram collapsed to all-zeros"):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

        replaced = {
            "observations": {
                "findings_by_plane": {"diagnostic_shape": 1},
            }
        }
        with self.assertRaisesRegex(RuntimeError, "histogram distribution collapsed"):
            HARNESS.validate_coverage_transition(expected, replaced, "test/crate")

    def test_validate_coverage_transition_rejects_suppressions_total_collapse(self):
        expected = {
            "observations": {
                "suppressions": {
                    "total": 2,
                    "by_kind": {"allow": 2},
                    "by_scope": {"file": 1, "item": 1},
                }
            }
        }
        actual = {
            "observations": {
                "suppressions": {
                    "total": 0,
                    "by_kind": {},
                    "by_scope": {},
                }
            }
        }
        with self.assertRaisesRegex(RuntimeError, "histogram collapsed to all-zeros"):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

        # Even if histograms are accepted, suppressions.total > 0 -> 0 is independently guarded.
        HARNESS.ACCEPTED_VANISHED_USED.clear()
        with self.assertRaisesRegex(
            RuntimeError, r"coverage dropped to zero: \$\.observations\.suppressions\.total"
        ):
            HARNESS.validate_coverage_transition(
                expected,
                actual,
                "test/crate",
                accept_vanished=("$.observations.suppressions.by_*",),
            )

        # Explicitly accepting suppressions.* allows the transition.
        HARNESS.ACCEPTED_VANISHED_USED.clear()
        HARNESS.validate_coverage_transition(
            expected,
            actual,
            "test/crate",
            accept_vanished=("$.observations.suppressions.*",),
        )
        self.assertIn("$.observations.suppressions.*", HARNESS.ACCEPTED_VANISHED_USED)

    def test_validate_coverage_transition_rejects_sloc_scanned_drop_to_zero(self):
        expected = {"observations": {"sloc_scanned": 200}}
        actual = {"observations": {"sloc_scanned": 0}}
        with self.assertRaisesRegex(
            RuntimeError, r"coverage dropped to zero: \$\.observations\.sloc_scanned"
        ):
            HARNESS.validate_coverage_transition(expected, actual, "test/crate")

    def test_t1_only_apps_projection_and_guards(self):
        ledger = sample_ledger()
        ledger["tier_receipts"][0] = {
            "tier": "t0",
            "state": {"state": "skipped", "reason": "tier_not_requested"},
            "files_measured": 0,
            "files_total": 0,
            "duration_ms": 0,
            "invocation_count": 0,
        }
        ledger.pop("suppressions")
        ledger["metrics_snapshot"].pop("semantic")

        projected = HARNESS.extract(ledger, "apps/helix", {"channel": "stable"}, t1_only=True)
        self.assertNotIn("semantic", projected["observations"])
        self.assertEqual(projected["observations"]["suppressions"]["total"], 0)
        HARNESS.validate_update(projected, t1_only=True)
        HARNESS.validate_initial_recording(projected, "apps/helix", t1_only=True)

    def test_tiers_manifest_parsing_and_selection(self):
        sample_toml = """
schema_version = 1

[tiers.fast_pr]
frozen = true
crates = ["test/thiserror", "test/fd"]

[tiers.valid]
frozen = false
crates = ["valid/serde"]

[tiers.test]
frozen = true
crates = [
    "test/fd",
    "test/regex",
    "test/thiserror",
]

[tiers.apps]
frozen = true
mode = "T1-only"
cleanup_target_heur = true
crates = ["apps/helix", "apps/ruff"]
"""
        parsed_fallback = HARNESS._parse_tiers_toml_fallback(sample_toml)["tiers"]
        with tempfile.TemporaryDirectory() as raw:
            manifest = Path(raw) / "tiers.toml"
            manifest.write_text(sample_toml, encoding="utf-8")
            loaded = HARNESS.load_tiers_manifest(manifest)

        self.assertEqual(parsed_fallback, loaded)
        self.assertEqual(
            HARNESS.select_tier_crates(loaded, "fast_pr"),
            ["test/thiserror", "test/fd"],
        )
        self.assertEqual(
            HARNESS.select_tier_crates(loaded, "all"),
            [
                "test/thiserror",
                "test/fd",
                "valid/serde",
                "test/regex",
                "apps/helix",
                "apps/ruff",
            ],
        )
        self.assertTrue(HARNESS.is_t1_only_crate("apps/helix", loaded))
        self.assertFalse(HARNESS.is_t1_only_crate("valid/serde", loaded))

    def test_frozen_test_update_guard_refuses_without_opt_in(self):
        tiers = {
            "test": {"frozen": True, "crates": ["test/mini-redis"]},
            "valid": {"frozen": False, "crates": ["valid/hyper"]},
            "apps": {"frozen": True, "mode": "T1-only", "crates": ["apps/helix"]},
        }
        with self.assertRaisesRegex(
            RuntimeError, "refusing --update on frozen crate"
        ):
            HARNESS.check_frozen_test_update_guard(["test/mini-redis"], tiers, False)
        with self.assertRaisesRegex(
            RuntimeError, "refusing --update on frozen crate"
        ):
            HARNESS.check_frozen_test_update_guard(["apps/helix"], tiers, False)
        # Explicit opt-in succeeds for frozen tiers.
        HARNESS.check_frozen_test_update_guard(["test/mini-redis", "apps/helix"], tiers, True)
        # Non-frozen tuning crates (`valid/`) are unaffected.
        HARNESS.check_frozen_test_update_guard(["valid/hyper"], tiers, False)


if __name__ == "__main__":
    unittest.main()
