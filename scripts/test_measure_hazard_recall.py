from pathlib import Path
import subprocess
import tempfile
import unittest

from measure_hazard_recall import (
    classify_alternative,
    mask_rust_noise,
    statement_context,
)


def classify(source: str, occurrence: int = 0):
    code = mask_rust_noise(source)
    needle = ".display()" if ".display()" in code else ".to_string_lossy()"
    offset = -1
    for _ in range(occurrence + 1):
        offset = code.index(needle, offset + 1)
    return classify_alternative(code, offset)


class AlternativeClassificationTests(unittest.TestCase):
    def test_stored_path_field_is_hazard_candidate(self):
        verdict, rule, reason = classify("task.file = path.to_string_lossy().to_string();")
        self.assertEqual((verdict, rule), ("hazard_candidate", "stored_identity_or_path"))
        self.assertIn("task.file", reason)

    def test_path_named_binding_is_hazard_candidate(self):
        verdict, rule, _ = classify("let path_str = file_path.display().to_string();")
        self.assertEqual((verdict, rule), ("hazard_candidate", "stored_identity_or_path"))

    def test_diagnostic_formatting_is_inert(self):
        verdict, rule, _ = classify(
            'report.errors.push(format!("failed at {}", path.display().to_string()));'
        )
        self.assertEqual(
            (verdict, rule),
            ("inert_presentation_or_diagnostic", "presentation_or_diagnostic"),
        )

    def test_display_method_alone_does_not_imply_presentation(self):
        verdict, rule, _ = classify("consume(path.display().to_string());")
        self.assertEqual((verdict, rule), ("unresolved", "unresolved_call_site"))

    def test_plural_collection_storage_is_hazard_candidate(self):
        for source, target in (
            ("paths.push(path.display().to_string());", "paths"),
            ("keys.insert(path.display().to_string());", "keys"),
            ("dirs.push(path.display().to_string());", "dirs"),
        ):
            with self.subTest(target=target):
                verdict, rule, reason = classify(source)
                self.assertEqual(
                    (verdict, rule),
                    ("hazard_candidate", "stored_identity_or_path_collection"),
                )
                self.assertIn(target, reason)

    def test_match_arms_do_not_share_classification_context(self):
        source = """match kind {
            0 => format!("{}", first.display().to_string()),
            _ => consume(second.display().to_string()),
        }"""
        self.assertEqual(classify(source, 0)[:2], (
            "inert_presentation_or_diagnostic", "presentation_or_diagnostic"
        ))
        self.assertEqual(classify(source, 1)[:2], ("unresolved", "unresolved_call_site"))

    def test_sibling_blocks_do_not_share_classification_context(self):
        source = """if condition {
            format!("{}", first.display().to_string())
        } else {
            consume(second.display().to_string())
        };"""
        self.assertEqual(classify(source, 0)[:2], (
            "inert_presentation_or_diagnostic", "presentation_or_diagnostic"
        ))
        self.assertEqual(classify(source, 1)[:2], ("unresolved", "unresolved_call_site"))

    def test_sibling_closures_do_not_share_classification_context(self):
        source = """let pair = (
            |p| format!("{}", p.display().to_string()),
            |p| consume(p.display().to_string()),
        );"""
        self.assertEqual(classify(source, 0)[:2], (
            "inert_presentation_or_diagnostic", "presentation_or_diagnostic"
        ))
        self.assertEqual(classify(source, 1)[:2], ("unresolved", "unresolved_call_site"))

    def test_outer_assignment_does_not_cross_a_closure_boundary(self):
        verdict, rule, _ = classify(
            "let path = source.map(|p| p.to_string_lossy().into_owned());"
        )
        self.assertEqual((verdict, rule), ("unresolved", "unresolved_call_site"))

    def test_preceding_closure_does_not_truncate_later_conversion(self):
        # Synthetic: no repository site has a closure followed by a separate
        # path conversion in one statement. This models ordinary PathBuf use.
        source = """use std::path::PathBuf;
fn main() {
    let paths = vec![PathBuf::from(".")];
    let rendered = paths.iter().find(|path| path.exists()).unwrap().display().to_string();
    assert!(!rendered.is_empty());
}
"""
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.rs"
            fixture.write_text(source)
            subprocess.run(
                ["rustc", "--edition=2021", str(fixture)],
                cwd=directory,
                check=True,
                capture_output=True,
                text=True,
            )

        code = mask_rust_noise(source)
        offset = code.index(".display()")
        context, relative = statement_context(code, offset)
        self.assertEqual(context[relative:], ".display().to_string();")

    def test_unknown_data_flow_stays_unresolved(self):
        verdict, rule, _ = classify("consume(path.to_string_lossy().to_string());")
        self.assertEqual((verdict, rule), ("unresolved", "unresolved_call_site"))


if __name__ == "__main__":
    unittest.main()
