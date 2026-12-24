from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import tempfile
import unittest

from wta.analyzer import analyze_sources, scan_repository
from wta.cli import main
from wta.report import apply_baseline, html_report, sarif_report, text_report

ROOT = Path(__file__).parents[1]
PATH = ".github/workflows/ci.yml"
TEXT = "on: pull_request\npermissions: {}\njobs:\n  review:\n    runs-on: ubuntu-latest\n    steps:\n      - id: report\n        run: echo '${{ github.event.pull_request.title }}'\n"


class Reports(unittest.TestCase):
    def test_sarif_has_multifile_codeflow(self):
        r = sarif_report(scan_repository(ROOT / "examples/risky"))
        f = next(x for x in r["runs"][0]["results"] if x["ruleId"] == "WTA001")
        locations = f["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertGreaterEqual(len(locations), 4)
        self.assertEqual(r["version"], "2.1.0")
        self.assertTrue(r["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_report_escapes_paths_and_control_characters(self):
        r = analyze_sources({'.github/workflows/<script>\u202e.yml': TEXT})
        output = html_report(r)
        self.assertIn('&lt;script&gt;', output)
        self.assertNotIn('<script>\u202e', output)
        self.assertIn('\\u202e', output)
        uri = sarif_report(r)["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertIn('%3Cscript%3E', uri)

    def test_hardcoded_script_values_are_not_reported(self):
        r = analyze_sources({PATH: TEXT.replace("echo '", "echo PRIVATE_TEST_SECRET_123 '")})
        for out in (json.dumps(r), text_report(r), html_report(r), json.dumps(sarif_report(r))):
            self.assertNotIn('PRIVATE_TEST_SECRET_123', out)

    def test_yaml_error_does_not_echo_source(self):
        r = analyze_sources({PATH: 'on: [push\nTOP_SECRET_123'})
        self.assertNotIn('TOP_SECRET_123', json.dumps(r))

    def test_baseline_stable_after_line_insertion(self):
        old = analyze_sources({PATH: TEXT})
        new = analyze_sources({PATH: '# comment\n' + TEXT})
        apply_baseline(new, old)
        self.assertEqual(new["findings"][0]["baseline_state"], "unchanged")

    def test_baseline_resolves_removed_candidate(self):
        old = analyze_sources({PATH: TEXT})
        new = scan_repository(ROOT / "examples/hardened")
        apply_baseline(new, old)
        self.assertEqual(new["resolved"], [old["findings"][0]["fingerprint"]])

    def test_incomplete_scan_never_claims_resolution(self):
        old = analyze_sources({PATH: TEXT})
        new = analyze_sources({})
        apply_baseline(new, old)
        self.assertEqual(new["resolved"], [])

    def test_reject_invalid_or_incomplete_baselines(self):
        old = analyze_sources({PATH: TEXT})
        invalid = deepcopy(old); invalid['findings'][0]['fingerprint'] = 'invalid'
        for baseline in ({}, [], analyze_sources({}), invalid):
            with self.assertRaises(ValueError):
                apply_baseline(deepcopy(old), baseline)

    def test_baseline_version_requires_an_integer(self):
        old = analyze_sources({PATH: TEXT})
        for version in (True, 1.0, "1"):
            with self.subTest(version=repr(version)), self.assertRaisesRegex(ValueError, "schema_version"):
                apply_baseline(deepcopy(old), dict(old, schema_version=version))

    def test_invalid_fingerprint_leaves_current_report_untouched(self):
        old = analyze_sources({PATH: TEXT})
        original = deepcopy(old)
        malformed = deepcopy(old)
        malformed["findings"].append({"fingerprint": 10**63})
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            apply_baseline(old, malformed)
        self.assertEqual(old, original)

    def test_all_digit_fingerprint_is_valid_as_text(self):
        baseline = analyze_sources({PATH: TEXT})
        fingerprint = "0" * 63 + "1"
        baseline["findings"][0]["fingerprint"] = fingerprint
        current = scan_repository(ROOT / "examples/hardened")
        self.assertEqual(apply_baseline(current, baseline)["resolved"], [fingerprint])

    def test_deterministic_reports(self):
        a = scan_repository(ROOT / "examples/risky")
        b = scan_repository(ROOT / "examples/risky")
        self.assertEqual(a, b)
        self.assertEqual(html_report(a), html_report(b))


class CLI(unittest.TestCase):
    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([str(x) for x in args])
        return code, out.getvalue(), err.getvalue()

    def test_default_review_mode_and_opt_in_gate(self):
        self.assertEqual(self.invoke(ROOT/'examples/risky')[0], 0)
        self.assertEqual(self.invoke(ROOT/'examples/risky', '--fail-on', 'high')[0], 1)
        self.assertEqual(self.invoke(ROOT/'examples/hardened', '--fail-on', 'medium')[0], 0)

    def test_missing_repository_is_error(self):
        code, output, _ = self.invoke(ROOT/'nonexistent', '--format', 'json')
        self.assertEqual(code, 2)
        self.assertTrue(json.loads(output)['incomplete'])

    def test_baseline_gate_only_new_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)/'baseline.json'
            self.assertEqual(self.invoke(ROOT/'examples/risky','--format','json','-o',base)[0], 0)
            self.assertEqual(self.invoke(ROOT/'examples/risky','--baseline',base,'--fail-on','high')[0], 0)

    def test_output_overwrite_is_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'report.json'
            target.write_text('original')
            self.assertEqual(self.invoke(ROOT/'examples/hardened','-o',target)[0], 2)
            self.assertEqual(target.read_text(), 'original')
            self.assertEqual(self.invoke(ROOT/'examples/hardened','-o',target,'--force')[0], 0)

    def test_output_symlink_refused_even_with_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'original'; target.write_text('keep')
            link=Path(tmp)/'link';link.symlink_to(target)
            self.assertEqual(self.invoke(ROOT/'examples/hardened','-o',link,'--force')[0], 2)
            self.assertEqual(target.read_text(),'keep')

    def test_invalid_baseline_does_not_overwrite_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)/'bad.json';base.write_text('not json')
            target=Path(tmp)/'result.json'
            self.assertEqual(self.invoke(ROOT/'examples/hardened','--baseline',base,'-o',target)[0], 2)
            self.assertFalse(target.exists())

    def test_invalid_baselines_keep_previous_report_even_with_force(self):
        mixed = analyze_sources({PATH: TEXT})
        valid = json.dumps(mixed)
        mixed["findings"].append({"fingerprint": 10**63})
        bad_inputs = {
            "numeric fingerprint": json.dumps(mixed),
            "duplicate findings": valid[:-1] + ', "findings": []}',
            "duplicate fingerprint": valid.replace('"fingerprint":', '"fingerprint": "private", "fingerprint":'),
        }
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "baseline.json"
            target = Path(tmp) / "report.json"
            target.write_text("previous report")
            for case, content in bad_inputs.items():
                with self.subTest(case=case):
                    base.write_text(content)
                    code, out, err = self.invoke(
                        ROOT / "examples/hardened", "--baseline", base, "--force", "-o", target
                    )
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn("baseline", err)
                    self.assertNotIn("private", err)
                    self.assertEqual(target.read_text(), "previous report")


if __name__ == '__main__':
    unittest.main()
