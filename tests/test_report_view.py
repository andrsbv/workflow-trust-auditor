import base64
import hashlib
import json
from pathlib import Path
import re
import unittest

from wta.analyzer import scan_repository
from wta.report import apply_baseline, html_report

ROOT = Path(__file__).resolve().parents[1]


class ReviewSession(unittest.TestCase):
    def setUp(self):
        self.report = scan_repository(ROOT / "examples/risky")

    def identity(self, scan):
        return re.search('data-report="([a-f0-9]{64})"', html_report(scan)).group(1)

    def test_digest_stable_across_json_object_order(self):
        reordered = json.loads(json.dumps(self.report, sort_keys=True))
        self.assertEqual(self.identity(self.report), self.identity(reordered))

    def test_reordering_findings_invalidates_marks(self):
        digest = self.identity(self.report)
        self.report["findings"].reverse()
        self.assertNotEqual(digest, self.identity(self.report))

    def test_different_baseline_invalidates_marks(self):
        digest = self.identity(self.report)
        apply_baseline(self.report, self.report.copy())
        self.assertNotEqual(digest, self.identity(self.report))

    def test_distinct_explanations_survive_without_repeating_the_heading(self):
        self.report["findings"] = [self.report["findings"][0]]
        f = self.report["findings"][0]
        f["title"] = f["message"] = "Sample review heading"
        self.assertEqual(html_report(self.report).count(f["title"]), 1)
        f["message"] = "Additional detail for this example"
        self.assertIn(f["message"], html_report(self.report))

    def test_file_controls_are_escaped_and_keep_the_report_identity(self):
        self.report["findings"][0]["location"]["path"] = 'review "B" & <sample>.yml'
        page = html_report(self.report)
        self.assertIn('data-path="review &quot;B&quot; &amp; &lt;sample&gt;.yml"', page)
        self.assertNotIn('<sample>', page)
        self.assertEqual(page.count("data-path="), len(self.report["findings"]))
        self.assertIn("name.textContent = path", page)

    def test_inline_script_matches_content_policy(self):
        page = html_report(self.report)
        self.assertEqual(page.count("<script>"), 1)
        script = page.split("<script>")[1].split("</script>")[0].encode()
        digest = base64.b64encode(hashlib.sha256(script).digest()).decode()
        self.assertIn("script-src 'sha256-" + digest + "'", page)
        self.assertIn("default-src 'none'", page)
        self.assertNotIn("localStorage", page)
        self.assertNotIn("sessionStorage", page)
