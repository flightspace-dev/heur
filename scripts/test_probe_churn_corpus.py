from __future__ import annotations

import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import probe_churn_corpus as probe  # noqa: E402

DAY = probe.SECONDS_PER_DAY


def make_commit(
    sha: str,
    day: int,
    subject: str,
    files: list[tuple[str, int | None, int | None]],
    *,
    base_epoch: int = 1_700_000_000,
) -> probe.CommitRecord:
    touches = tuple(probe.FileTouch(path=p, added=a, deleted=d) for p, a, d in files)
    return probe.CommitRecord(
        sha=sha,
        commit_time=base_epoch + day * DAY,
        subject=subject,
        is_bugfix=probe.is_bugfix_subject(subject),
        files=touches,
    )


class BugfixMatcherTests(unittest.TestCase):
    def test_matches_true_bugfix_subjects(self):
        for subj in (
            "fix(churn): handle shallow clones",
            "Fix panic on empty slice",
            "Revert \"feat: break everything\"",
            "hotfix: patch memory leak",
            "bug: incorrect offset",
            "Add regression test for #123",
        ):
            with self.subTest(subj=subj):
                self.assertTrue(probe.is_bugfix_subject(subj))

    def test_rejects_noise_and_fixup_subjects(self):
        for subj in (
            "feat: strip workspace prefix",
            "refactor: clean path suffix helper",
            "fixup! feat: initial scaffold",
            "docs: update README",
            "style: cargo fmt",
        ):
            with self.subTest(subj=subj):
                self.assertFalse(probe.is_bugfix_subject(subj))


class GitLogParserTests(unittest.TestCase):
    def test_parse_name_only_z_handles_dedup_non_rs_and_invalid_ts(self):
        raw = (
            b"__HEUR_COMMIT__\x00aaa111\x001700000100\x00fix: bug one\n"
            b"src/lib.rs\x00src/lib.rs\x00README.md\x00./src/mod.rs\x00\x00"
            b"__HEUR_COMMIT__\x00badts\x00not_an_int\x00fix: corrupted\n"
            b"src/bad.rs\x00\x00"
            b"__HEUR_COMMIT__\x00bbb222\x001700000000\x00feat: add helper\n"
            b"src/helper.rs\x00"
        )
        commits, invalid_ts = probe.parse_git_log_z(raw, "name_only")
        self.assertEqual(invalid_ts, 1)
        self.assertEqual(len(commits), 2)
        self.assertEqual(commits[0].sha, "aaa111")
        self.assertTrue(commits[0].is_bugfix)
        self.assertEqual([f.path for f in commits[0].files], ["src/lib.rs", "src/mod.rs"])
        self.assertEqual(commits[1].sha, "bbb222")
        self.assertFalse(commits[1].is_bugfix)
        self.assertEqual([f.path for f in commits[1].files], ["src/helper.rs"])

    def test_parse_numstat_z_handles_renames_binaries_and_replacement_ratio(self):
        raw = (
            b"__HEUR_COMMIT__\x00ccc333\x001700000200\x00refactor: rework parser\n"
            b"10\t10\tsrc/rework.rs\x00"
            b"50\t0\tsrc/append.rs\x00"
            b"-\t-\tsrc/binary.rs\x00"
            b"5\t15\t\x00src/old_name.rs\x00src/new_name.rs\x00"
        )
        commits, invalid_ts = probe.parse_git_log_z(raw, "numstat")
        self.assertEqual(invalid_ts, 0)
        self.assertEqual(len(commits), 1)
        by_path = {f.path: f for f in commits[0].files}
        self.assertEqual(set(by_path.keys()), {"src/rework.rs", "src/append.rs", "src/binary.rs", "src/new_name.rs"})
        self.assertAlmostEqual(by_path["src/rework.rs"].replacement_ratio, 1.0)
        self.assertAlmostEqual(by_path["src/append.rs"].replacement_ratio, 0.0)
        self.assertAlmostEqual(by_path["src/binary.rs"].replacement_ratio, 0.0)
        # 2*min(5,15)/(5+15) = 10/20 = 0.5
        self.assertAlmostEqual(by_path["src/new_name.rs"].replacement_ratio, 0.5)


class ScoringAndModelsTests(unittest.TestCase):
    def test_dual_clock_decay_sweep_attenuation_and_short_lag_repeats(self):
        base_epoch = 1_700_000_000
        anchor = base_epoch + 100 * DAY
        commits = [
            # Focused recent repeat on src/hot.rs (2 touches 2 days apart)
            make_commit("c1", 100, "fix: hot 1", [("src/hot.rs", 10, 10)], base_epoch=base_epoch),
            make_commit("c2", 98, "fix: hot 2", [("src/hot.rs", 10, 10)], base_epoch=base_epoch),
            # Old file touched 50 days ago
            make_commit("c3", 50, "feat: old", [("src/old.rs", 10, 10)], base_epoch=base_epoch),
            # 100-file bulk sweep touching src/swept.rs
            make_commit(
                "c4",
                100,
                "style: fmt",
                [(f"src/swept_{i:03d}.rs", 5, 5) for i in range(100)],
                base_epoch=base_epoch,
            ),
        ]
        signals = probe.score_checkpoint(commits, anchor)
        self.assertEqual(signals["src/hot.rs"].short_lag_repeats, 1)
        self.assertEqual(signals["src/hot.rs"].activity_state, "active")
        self.assertEqual(signals["src/old.rs"].activity_state, "cooling")
        # Focused hot file far outranks both cooled file and bulk-swept file
        ranked = probe.rank_files(signals, "name_only_dual_clock")
        self.assertEqual(ranked[0], "src/hot.rs")
        self.assertGreater(
            signals["src/hot.rs"].scores["name_only_dual_clock"],
            10.0 * signals["src/swept_000.rs"].scores["name_only_dual_clock"],
        )

    def test_numstat_candidate_upweights_replacement_over_pure_addition(self):
        base_epoch = 1_700_000_000
        anchor = base_epoch + 10 * DAY
        commits = [
            make_commit(
                "c1",
                10,
                "edit both",
                [("src/append_only.rs", 100, 0), ("src/rework.rs", 50, 50)],
                base_epoch=base_epoch,
            ),
        ]
        signals = probe.score_checkpoint(commits, anchor)
        # Baseline scores them identically (tied -> alphabetical: append_only first)
        self.assertAlmostEqual(
            signals["src/append_only.rs"].scores["name_only_dual_clock"],
            signals["src/rework.rs"].scores["name_only_dual_clock"],
        )
        # Candidate A gives rework.rs 3x the weight of append_only.rs (1.5 vs 0.5)
        self.assertAlmostEqual(
            signals["src/rework.rs"].scores["numstat_rework"],
            3.0 * signals["src/append_only.rs"].scores["numstat_rework"],
        )
        self.assertEqual(probe.rank_files(signals, "numstat_rework")[0], "src/rework.rs")

    def test_eb_shrinkage_prevents_small_sample_spike_over_sustained_bug_magnet(self):
        base_epoch = 1_700_000_000
        anchor = base_epoch + 20 * DAY
        commits = [
            # One-off 1/1 bugfix file (raw rate 100%)
            make_commit("s0", 20, "fix: tiny typo", [("src/one_off.rs", 1, 1)], base_epoch=base_epoch),
        ]
        # Sustained bug magnet: 10 bugfix + 2 non-bugfix (raw rate 83%, much larger n_eff)
        for i in range(10):
            commits.append(
                make_commit(f"m{i}", 20 - (i % 5), "fix: real defect", [("src/magnet.rs", 5, 5)], base_epoch=base_epoch)
            )
        for i in range(2):
            commits.append(
                make_commit(f"f{i}", 18 - i, "feat: tweak", [("src/magnet.rs", 5, 5)], base_epoch=base_epoch)
            )
        # Background non-bugfix noise so repo prior is realistic (< 0.5)
        for i in range(20):
            commits.append(
                make_commit(f"bg{i}", 15, "feat: feature work", [(f"src/bg_{i}.rs", 10, 0)], base_epoch=base_epoch)
            )

        signals = probe.score_checkpoint(commits, anchor)
        # Empirical-Bayes posterior rate for sustained 10/12 magnet exceeds 1/1 spike!
        self.assertGreater(signals["src/magnet.rs"].eb_bug_rate, signals["src/one_off.rs"].eb_bug_rate)
        self.assertEqual(probe.rank_files(signals, "eb_bug_ratio")[0], "src/magnet.rs")

    def test_future_skewed_timestamp_clamps_age_to_zero(self):
        base_epoch = 1_700_000_000
        anchor = base_epoch + 10 * DAY
        commits = [
            make_commit("skew", 12, "fix: clock skew", [("src/skew.rs", 4, 4)], base_epoch=base_epoch),
        ]
        signals = probe.score_checkpoint(commits, anchor)
        # Age clamped to 0, lag_k=0, n_files=1 => fast_mass == 1.0
        self.assertAlmostEqual(signals["src/skew.rs"].fast_mass, 1.0)


class GroundTruthAndMetricsTests(unittest.TestCase):
    def test_ground_truth_ignores_bulk_sweeps_and_selects_focused_rework_or_bugfix(self):
        base_epoch = 1_700_000_000
        forward = [
            # Multi-commit focused rework (2 non-bugfix touches)
            make_commit("f1", 5, "refactor: step 1", [("src/rework.rs", 10, 10)], base_epoch=base_epoch),
            make_commit("f2", 10, "refactor: step 2", [("src/rework.rs", 8, 8)], base_epoch=base_epoch),
            # Single focused bugfix
            make_commit("f3", 12, "fix: crash", [("src/buggy.rs", 3, 2)], base_epoch=base_epoch),
            # Single non-bugfix touch -> NOT ground truth
            make_commit("f4", 15, "feat: minor", [("src/minor.rs", 5, 0)], base_epoch=base_epoch),
            # 60-file bulk sweep with "fix" in subject -> ignored as bulk sweep!
            make_commit(
                "f5",
                16,
                "fix: cargo clippy --fix across workspace",
                [(f"src/bulk_{i}.rs", 1, 1) for i in range(60)],
                base_epoch=base_epoch,
            ),
        ]
        positives = probe.build_forward_ground_truth(forward)
        self.assertEqual(positives, {"src/rework.rs", "src/buggy.rs"})

    def test_precision_recall_and_lift_calculations(self):
        ranked = [f"f{i}.rs" for i in range(15)]
        positives = {"f0.rs", "f2.rs", "f9.rs", "f14.rs"}
        p10, r10, hits = probe.precision_recall_at_k(ranked, positives, k=10)
        self.assertEqual(hits, 3)
        self.assertAlmostEqual(p10, 0.3)
        self.assertAlmostEqual(r10, 0.75)
        self.assertAlmostEqual(probe.relative_lift_pct(0.33, 0.30), 10.0)
        self.assertEqual(probe.relative_lift_pct(0.0, 0.0), 0.0)
        self.assertIsNone(probe.relative_lift_pct(0.2, 0.0))

    def test_post_refactor_cooldown_drops_quiet_files_in_rank(self):
        base_epoch = 1_700_000_000
        commits = [
            # Steady background history before burst so repo bugfix prior is well-formed
            make_commit("bg0", 20, "fix: early bug", [("src/bg.rs", 5, 5)], base_epoch=base_epoch),
            make_commit("bg1", 25, "feat: early feat", [("src/bg.rs", 10, 0)], base_epoch=base_epoch),
        ]
        # Days 45..55: src/cooled.rs heavily refactored (6 focused commits), quiet after day 55.
        for i in range(6):
            commits.append(
                make_commit(f"cool{i}", 45 + i, "refactor: big cleanup", [("src/cooled.rs", 20, 20)], base_epoch=base_epoch)
            )
        # Days 75..98: 12 other files become actively edited while src/cooled.rs stays quiet.
        for j in range(12):
            for k in range(3):
                commits.append(
                    make_commit(
                        f"act_{j}_{k}",
                        75 + j + k,
                        "fix: active work" if k == 0 else "feat: active feature",
                        [(f"src/active_{j:02d}.rs", 10, 10)],
                        base_epoch=base_epoch,
                    )
                )
        t_now = base_epoch + 100 * DAY
        cd = probe.evaluate_post_refactor_cooldown(commits, [t_now], lookback_days=180)
        for m in probe.MODELS:
            self.assertEqual(cd[m]["cohort_observations"], 1)
            self.assertGreater(cd[m]["median_rank_drop"], 5)
            self.assertEqual(cd[m]["exited_top10_rate"], 1.0)
        self.assertLess(cd["name_only_dual_clock"]["median_score_decay_ratio"], 0.15)
        self.assertLess(cd["numstat_rework"]["median_score_decay_ratio"], 0.15)
        self.assertLess(cd["eb_bug_ratio"]["median_score_decay_ratio"], 0.50)

    def test_bulk_sweep_immunity_preserves_top10_under_500_file_sweep(self):
        base_epoch = 1_700_000_000
        commits = []
        # Create 25 files with distinct focused activity levels
        for i in range(25):
            touches = 25 - i
            for k in range(touches):
                commits.append(
                    make_commit(
                        f"c_{i}_{k}",
                        90 + (k % 10),
                        "fix: focused" if k % 2 == 0 else "feat: update",
                        [(f"src/file_{i:02d}.rs", 10, 10)],
                        base_epoch=base_epoch,
                    )
                )
        head_time = base_epoch + 100 * DAY
        sw = probe.evaluate_bulk_sweep_immunity(commits, head_time, lookback_days=180, sweep_size=500)
        for m in probe.MODELS:
            self.assertGreaterEqual(sw[m]["spearman_rho"], 0.99)
            self.assertEqual(sw[m]["top10_overlap"], 1.0)
            self.assertEqual(sw[m]["sweep_intruders_in_top10"], 0)


class PromotionGateTests(unittest.TestCase):
    def _mock_repo_result(
        self,
        name: str,
        style: str,
        base_p: float,
        base_r: float,
        ns_p: float,
        ns_r: float,
        eb_p: float,
        eb_r: float,
        *,
        no_180_s: float = 0.20,
        ns_180_s: float = 0.80,
    ) -> dict:
        return {
            "name": name,
            "style": style,
            "latency": {
                "name_only_180d_s": no_180_s,
                "numstat_180d_s": ns_180_s,
                "name_only_5000_s": no_180_s * 2.0,
                "numstat_5000_s": ns_180_s * 2.0,
                "name_only_180d_bytes": 1000,
                "numstat_180d_bytes": 2000,
                "name_only_5000_bytes": 2000,
                "numstat_5000_bytes": 4000,
                "numstat_vs_name_only_180d_ratio": round(ns_180_s / no_180_s, 2),
                "numstat_vs_name_only_5000_ratio": round(ns_180_s / no_180_s, 2),
            },
            "forward_prediction": {
                "checkpoints": [
                    {
                        "label": "T0",
                        "skipped": False,
                        "models": {
                            "name_only_dual_clock": {"precision_at_10": base_p, "recall_at_10": base_r, "f1_at_10": 0.0, "hits_at_10": 1},
                            "numstat_rework": {"precision_at_10": ns_p, "recall_at_10": ns_r, "f1_at_10": 0.0, "hits_at_10": 1},
                            "eb_bug_ratio": {"precision_at_10": eb_p, "recall_at_10": eb_r, "f1_at_10": 0.0, "hits_at_10": 1},
                        },
                    }
                ]
            },
            "post_refactor_cooldown": {
                m: {"median_rank_drop": 5.0, "median_score_decay_ratio": 0.15}
                for m in probe.MODELS
            },
            "bulk_sweep_immunity": {
                m: {"spearman_rho": 0.999, "top10_overlap": 1.0}
                for m in probe.MODELS
            },
        }

    def test_promotion_gate_passes_only_when_both_lift_and_latency_pass(self):
        # 4 styles:
        # - numstat_rework gets +15% lift on 4/4 styles, BUT apps/ruff latency is 4.5s (>= 1.0s) -> REJECT
        # - eb_bug_ratio gets +12% lift on 3/4 styles (75%), AND name_only latency is 0.30s (< 1.0s) -> PROMOTE
        repos = [
            self._mock_repo_result("apps/ruff", "style_a", 0.40, 0.40, 0.46, 0.46, 0.45, 0.45, no_180_s=0.30, ns_180_s=4.50),
            self._mock_repo_result("r2", "style_b", 0.40, 0.40, 0.46, 0.46, 0.45, 0.45),
            self._mock_repo_result("r3", "style_c", 0.40, 0.40, 0.46, 0.46, 0.45, 0.45),
            self._mock_repo_result("r4", "style_d", 0.40, 0.40, 0.46, 0.46, 0.40, 0.40),  # EB 0% lift on style_d
        ]
        agg = probe.aggregate_by_style_and_evaluate_gate(repos)
        gate_ns = agg["promotion_gate"]["numstat_rework"]
        gate_eb = agg["promotion_gate"]["eb_bug_ratio"]

        self.assertTrue(gate_ns["lift_gate_passed"])
        self.assertFalse(gate_ns["latency_gate_passed"])
        self.assertEqual(gate_ns["verdict"], "REJECT")

        self.assertTrue(gate_eb["lift_gate_passed"])
        self.assertTrue(gate_eb["latency_gate_passed"])
        self.assertEqual(gate_eb["styles_passing_lift"], 3)
        self.assertEqual(gate_eb["verdict"], "PROMOTE")
        self.assertEqual(agg["overall_verdict"], "PROMOTE_CANDIDATE")

    def test_promotion_gate_rejects_below_75_percent_style_coverage(self):
        # Only 2/4 styles (50%) pass >=10% lift -> REJECT even with fast latency
        repos = [
            self._mock_repo_result("apps/ruff", "style_a", 0.40, 0.40, 0.48, 0.48, 0.48, 0.48, no_180_s=0.20, ns_180_s=0.50),
            self._mock_repo_result("r2", "style_b", 0.40, 0.40, 0.48, 0.48, 0.48, 0.48),
            self._mock_repo_result("r3", "style_c", 0.40, 0.40, 0.41, 0.41, 0.39, 0.39),
            self._mock_repo_result("r4", "style_d", 0.40, 0.40, 0.40, 0.40, 0.38, 0.38),
        ]
        agg = probe.aggregate_by_style_and_evaluate_gate(repos)
        self.assertEqual(agg["promotion_gate"]["numstat_rework"]["verdict"], "REJECT")
        self.assertEqual(agg["promotion_gate"]["eb_bug_ratio"]["verdict"], "REJECT")
        self.assertEqual(agg["overall_verdict"], "KEEP_BASELINE_ONLY")


class EndToEndReadOnlyRepoTest(unittest.TestCase):
    def test_probe_repository_on_temp_git_repo_is_readonly_and_parses_all_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "sample_repo"
            repo.mkdir()
            env = {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }

            def git(*args: str, ts: int | None = None) -> str:
                run_env = dict(env)
                if ts is not None:
                    run_env["GIT_AUTHOR_DATE"] = f"{ts} +0000"
                    run_env["GIT_COMMITTER_DATE"] = f"{ts} +0000"
                out = subprocess.check_output(
                    ["git", "-C", str(repo), *args],
                    env=run_env,
                    text=True,
                )
                return out

            git("init", "-q")
            (repo / "src").mkdir()
            base_ts = 1_750_000_000

            # Build commits spanning 120 days so T0(90d), T1(60d), T2(30d) all have history & forward ground truth.
            commit_plan = [
                (0, "src/core.rs", "fn a() { 1 }\nfn b() { 2 }\n", "feat: init core"),
                (10, "src/core.rs", "fn a() { 2 }\nfn b() { 2 }\n", "fix: core edge case"),
                (20, "src/util.rs", "fn u() { 1 }\n", "feat: add util"),
                (40, "src/core.rs", "fn a() { 3 }\nfn b() { 3 }\n", "fix: core crash"),
                (45, "src/core.rs", "fn a() { 4 }\nfn b() { 3 }\n", "fix: core follow-up"),
                (70, "src/core.rs", "fn a() { 5 }\nfn b() { 4 }\n", "fix: core regression"),
                (75, "src/util.rs", "fn u() { 2 }\n", "refactor: util cleanup"),
                (78, "src/util.rs", "fn u() { 3 }\n", "refactor: util cleanup 2"),
                (100, "src/core.rs", "fn a() { 6 }\nfn b() { 5 }\n", "fix: core again"),
                (110, "src/core.rs", "fn a() { 7 }\nfn b() { 5 }\n", "fix: core final"),
                (120, "src/new.rs", "fn n() { 1 }\n", "feat: new module"),
            ]
            for day_off, rel, content, msg in commit_plan:
                target = repo / rel
                target.write_text(content, encoding="utf-8")
                git("add", rel)
                git("commit", "-q", "-m", msg, ts=base_ts + day_off * DAY)

            status_before = git("status", "--porcelain")
            self.assertEqual(status_before, "")

            spec = probe.RepoSpec(name="apps/ruff", path=repo, style="squash_app_monorepo")
            res = probe.probe_repository(spec, checkpoint_days=(90, 60, 30))

            status_after = git("status", "--porcelain")
            self.assertEqual(status_after, "")
            self.assertEqual(res["commits_parsed_name_only"], len(commit_plan))
            self.assertEqual(res["commits_parsed_numstat"], len(commit_plan))
            self.assertEqual(res["forward_prediction"]["evaluated_checkpoints"], 3)
            self.assertIsNotNone(res["bulk_sweep_immunity"]["name_only_dual_clock"]["spearman_rho"])

            agg = probe.aggregate_by_style_and_evaluate_gate([res])
            report = {
                "schema_version": 1,
                "generated_at_utc": "2026-12-11T00:00:00Z",
                "config": {
                    "checkpoint_days": [90, 60, 30],
                    "lookback_days": 180,
                    "forward_days": 30,
                    "max_count": 5000,
                },
                "repositories": [res],
                "aggregate": agg,
            }
            md = probe.render_markdown_summary(report)
            self.assertIn("Promotion Gate Verdict", md)
            self.assertIn("apps/ruff", md)


if __name__ == "__main__":
    unittest.main()
