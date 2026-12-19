"""Bad/good fixture pairs per rule. All fixtures are synthetic."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from rattle_contract_linter.cli import main  # noqa: E402
from rattle_contract_linter.core import lint_text  # noqa: E402


def ids(text, path="src/lib.rt"):
    return [f.rule_id for f in lint_text(text, path=path)]


class TestPatternBinder(unittest.TestCase):
    def test_bad_constant(self):
        self.assertIn("RCL001", ids(
            "fn f() -> Option<usize>\n    ensures { result ≡ Some LIMIT }\n{ todo() }"))

    def test_bad_suffixed_literal(self):
        self.assertIn("RCL001", ids(
            "fn f() ensures { result ≡ Some 1u8 } { }"))

    def test_bad_signed_and_char(self):
        self.assertIn("RCL001", ids("fn f() ensures { result ≡ Some -1 } { }"))
        self.assertIn("RCL001", ids("fn f() ensures { result ≡ Some 'a' } { }"))

    def test_bad_variant_path(self):
        self.assertIn("RCL001", ids(
            "fn f() ensures { result ≡ Some Color::Red } { }"))

    def test_bad_let_pattern(self):
        self.assertIn("RCL001", ids(
            "fn f() ensures { let (Hue::Warm, n) = result } { }"))

    def test_good_qualified_constant(self):
        self.assertNotIn("RCL001", ids(
            "fn f() ensures { result ≡ Some types.LIMIT } { }"))

    def test_good_lowercase_binder_and_none(self):
        self.assertNotIn("RCL001", ids(
            "fn f() ensures { result ≡ Some value } { }"))
        self.assertNotIn("RCL001", ids(
            "fn f() ensures { result ≡ Some None } { }"))

    def test_good_expression_position(self):
        # Constructor applied to a constant as a term is not a pattern.
        self.assertNotIn("RCL001", ids(
            "fn f() ensures { specs.check (Some LIMIT) result } { }"))


class TestVacuousAndOld(unittest.TestCase):
    def test_bad_vacuous(self):
        for body in ("true", "⊤", "tt", "result ≡ result"):
            self.assertIn("RCL002", ids(f"fn f() ensures {{ {body} }} {{ }}"), body)

    def test_good_ensures(self):
        self.assertNotIn("RCL002", ids(
            "fn f() ensures { result ≡ types.LIMIT } { }"))

    def test_bad_only_old(self):
        self.assertIn("RCL003", ids(
            "fn f(x: &mut u8) ensures { x.old ≡ 1 } { }"))

    def test_good_new_and_result(self):
        self.assertNotIn("RCL003", ids(
            "fn f(x: &mut u8) ensures { x.new ≡ x.old + 1 } { }"))


class TestUnsatisfiable(unittest.TestCase):
    def test_bad(self):
        for body in ("false", "⊥", "x < x", "3 < 1"):
            self.assertIn("RCL004", ids(f"fn f() requires {{ {body} }} {{ }}"), body)

    def test_good(self):
        self.assertNotIn("RCL004", ids("fn f() requires { 0 < size } { }"))


class TestBuildRules(unittest.TestCase):
    def test_proved_false(self):
        self.assertIn("RCL005", ids(
            'rattle_library(name = "x", proved = False)', path="BUILD.bazel"))
        self.assertNotIn("RCL005", ids(
            'rattle_library(name = "x")', path="BUILD.bazel"))

    def test_unproved(self):
        self.assertIn("RCL006", ids(
            'rattle_library(name = "x", unproved = ["a"])', path="BUILD.bazel"))

    def test_axioms(self):
        self.assertIn("RCL007", ids(
            'rattle_library(name = "x", axioms = ["antt"])', path="BUILD.bazel"))
        self.assertIn("RCL007", ids(
            'rattle_library(name = "x", axioms = AXIOMS)', path="BUILD.bazel"))
        self.assertNotIn("RCL007", ids(
            'rattle_library(name = "x", axioms = [])', path="BUILD.bazel"))


class TestTrustSurface(unittest.TestCase):
    def test_unconfined(self):
        self.assertIn("RCL008", ids("#[unconfined]\nfn main() { }"))
        self.assertNotIn("RCL008", ids("#[total]\nfn f() { }"))

    def test_extern_block(self):
        self.assertIn("RCL009", ids('unsafe extern "C" {\n fn puts();\n}'))
        self.assertNotIn("RCL009", ids('extern "C" fn(A) -> R;'))

    def test_new_in_requires(self):
        self.assertIn("RCL010", ids(
            "fn f(x: &mut u8) requires { x.new ≡ 1 } { }"))
        self.assertNotIn("RCL010", ids(
            "fn f(x: &mut u8) requires { specs.new_mapping x } { }"))
        self.assertNotIn("RCL010", ids(
            "fn f(x: &mut u8) ensures { x.new ≡ 1 } { }"))

    def test_cell_equality(self):
        self.assertIn("RCL011", ids(
            "fn f(a: &Cell<u8>) ensures { result ≡ a } { }"))
        self.assertNotIn("RCL011", ids(
            "fn f() ensures { result ≡ specs.ShareACell a b } { }"))

    def test_partial_spec(self):
        self.assertIn("RCL012", ids(
            "fn f() spec { λ run. partial (λ _ _. any_effects) "
            "requires run ensures } { }"))
        self.assertNotIn("RCL012", ids(
            "fn f() spec { λ run. total (λ _ _. no_effects) "
            "requires run ensures } { }"))

    def test_allows_main(self):
        self.assertIn("RCL013", ids(
            'allowances = [("main", unrestricted)]', path="specs/Allows.antt"))
        self.assertNotIn("RCL013", ids(
            'allowances = [("run", unrestricted)]', path="specs/Allows.antt"))


class TestTextHazards(unittest.TestCase):
    def test_control_characters(self):
        self.assertIn("RCL014", ids("fn f() { } \x1b[31m"))
        self.assertNotIn("RCL014", ids("fn f() {\n\tlet x = 1;\n}"))

    def test_tab_before_comment(self):
        self.assertIn("RCL015", ids("x = 1\t-- not a comment", path="specs/Lib.antt"))
        self.assertNotIn("RCL015", ids("x = 1  -- a comment", path="specs/Lib.antt"))


class TestSuppressionAndCli(unittest.TestCase):
    def test_inline_suppression(self):
        text = ("fn f() ensures { result ≡ Some LIMIT } { } "
                "// rattle-contract-linter: ignore RCL001")
        self.assertNotIn("RCL001", ids(text))

    def test_suppression_above_line(self):
        text = ("// specguard: ignore RCL002\n"
                "fn f() ensures { true } { }")
        self.assertNotIn("RCL002", ids(text))

    def test_cli_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "lib.rt")
            with open(p, "w") as fh:
                fh.write("fn f() ensures { result ≡ Some LIMIT } { }\n")
            self.assertEqual(main([p, "--format", "json"]), 1)       # error fails
            self.assertEqual(main([p, "--fail-on", "never"]), 0)
            self.assertEqual(main([p, "--rules", "RCL002"]), 0)      # rule filtered
            self.assertEqual(main([d, "--format", "sarif",
                                   "--fail-on", "never"]), 0)

    def test_json_shape(self):
        findings = lint_text("fn f() ensures { true } { }", path="a.rt")
        doc = json.loads(json.dumps([f.to_dict() for f in findings]))
        self.assertEqual(doc[0]["rule_id"], "RCL002")
        self.assertEqual(doc[0]["line"], 1)


if __name__ == "__main__":
    unittest.main()


class TestClosureSpecInMacro(unittest.TestCase):
    def test_bad_macro_invocation(self):
        self.assertIn("RCL016", ids(
            "fn f() { spawn!(move |x: u8| spec { λ run. total requires run ensures } { x }); }"))
        self.assertIn("RCL016", ids(
            "fn f() { wrap!(|x| always io { Own Runs io.log } { x }); }"))

    def test_good_direct_closure(self):
        self.assertNotIn("RCL016", ids(
            "fn f() { promise.spawn(move |x: u8| spec { λ run. total requires run ensures } { x }); }"))

    def test_good_macro_without_closure_spec(self):
        self.assertNotIn("RCL016", ids(
            "fn f() { assert!(matches!(x, Some(1))); }"))

    def test_bidi_control_character(self):
        self.assertIn("RCL014", ids('fn f() { let s = "x\u202e"; }'))
