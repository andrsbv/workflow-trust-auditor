from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from wta.analyzer import analyze_sources, may_execute_workspace, mutable_reference, scan_repository
from wta.parser import InputError, parse

PIN = "3d3c42e5aac5ba805825da76410c181273ba90b1"
PATH = ".github/workflows/ci.yml"


def workflow(steps, event="pull_request", permissions="permissions: {contents: read}\n", job_extra=""):
    return f"on: {event}\n{permissions}jobs:\n  build:\n    runs-on: ubuntu-latest\n{job_extra}    steps:\n{steps}"


def analyze(text):
    return analyze_sources({PATH: text})


def rules(result):
    return {f["rule_id"] for f in result["findings"]}


class Parsing(unittest.TestCase):
    def test_on_key_is_not_boolean(self):
        self.assertIn("on", parse(workflow("      - run: echo ok\n"), PATH).data)

    def test_duplicate_key(self):
        self.assertTrue(analyze("on: push\njobs: {}\njobs: {}\n")["incomplete"])

    def test_alias_rejected(self):
        r = analyze(workflow("      - &shared {run: 'echo ok'}\n      - *shared\n"))
        self.assertTrue(r["incomplete"])

    def test_merge_rejected(self):
        self.assertTrue(analyze("on: push\njobs: {build: {<<: {}, steps: []}}")["incomplete"])

    def test_python_tag_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker"
            text = "!!python/object/apply:os.system ['touch " + str(marker) + "']"
            self.assertTrue(analyze(text)["incomplete"])
            self.assertFalse(marker.exists())

    def test_multiple_documents(self):
        text = workflow("      - run: echo ok\n")
        self.assertTrue(analyze(text + "---\n" + text)["incomplete"])

    def test_depth_and_size_limits(self):
        for text in ("[" * 50 + "]" * 50, "x" * 262145):
            with self.subTest(kind=len(text)):
                self.assertTrue(analyze(text)["incomplete"])

    def test_bad_job_shape(self):
        self.assertTrue(analyze("on: push\njobs: {build: {steps: oops}}")["incomplete"])

    def test_invalid_permissions(self):
        self.assertTrue(analyze(workflow("      - run: echo ok\n", permissions="permissions: {contents: root}\n"))["incomplete"])

    def test_empty_input(self):
        self.assertTrue(analyze_sources({})["incomplete"])


class FlowAnalysis(unittest.TestCase):
    def test_direct_script_injection_candidate(self):
        r = analyze(workflow("      - run: echo '${{ github.event.pull_request.title }}'\n"))
        self.assertEqual(rules(r), {"WTA001"})
        self.assertEqual(r["findings"][0]["location"]["line"], 7)

    def test_safe_environment_data(self):
        r = analyze(workflow("      - env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: printf '%s' \"$TITLE\"\n"))
        self.assertFalse(r["incomplete"])
        self.assertEqual(rules(r), set())

    def test_env_expression_reintroduces_script_risk(self):
        r = analyze(workflow("      - env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: echo '${{ env.TITLE }}'\n"))
        f = r["findings"][0]
        self.assertEqual(f["rule_id"], "WTA001")
        self.assertTrue(any("env.TITLE" in t["message"] for t in f["trace"]))

    def test_step_env_override_clears_parent_taint(self):
        r = analyze(workflow("      - env: {TITLE: fixed}\n        run: echo '${{ env.TITLE }}'\n", job_extra="    env:\n      TITLE: ${{ github.event.pull_request.title }}\n"))
        self.assertNotIn("WTA001", rules(r))

    def test_quoted_expression_literal(self):
        r = analyze(workflow('      - run: echo "${{ \'github.event.pull_request.title\' }}"\n'))
        self.assertNotIn("WTA001", rules(r))

    def test_bracket_event_reference(self):
        r = analyze(workflow('      - run: echo "${{ github[\'event\'][\'pull_request\'][\'title\'] }}"\n'))
        self.assertIn("WTA001", rules(r))

    def test_github_script_sink(self):
        r = analyze(workflow(f"      - uses: actions/github-script@{PIN}\n        with:\n          script: console.log('${{{{ github.event.issue.title }}}}')\n", event="issues"))
        self.assertIn("WTA001", rules(r))

    def test_local_reusable_input_provenance(self):
        root = Path(__file__).parents[1] / "examples/risky"
        r = scan_repository(root)
        self.assertFalse(r["incomplete"], r["errors"])
        self.assertEqual(len(r["calls"]), 2)
        f = next(x for x in r["findings"] if x["rule_id"] == "WTA001")
        self.assertEqual(f["location"]["path"], ".github/workflows/publish.yml")
        self.assertEqual({x["path"] for x in f["trace"]}, {PATH, ".github/workflows/relay.yml", ".github/workflows/publish.yml"})
        self.assertEqual(len(f["context"]), 3)

    def test_callee_cannot_expand_caller_permissions(self):
        caller = "on: push\npermissions: {contents: read}\njobs:\n  call:\n    uses: ./.github/workflows/called.yml\n"
        child = workflow("      - run: echo ok\n", event="workflow_call", permissions="permissions: write-all\n")
        r = analyze_sources({PATH: caller, ".github/workflows/called.yml": child})
        child_job = next(j for j in r["jobs"] if j["path"].endswith("called.yml"))
        self.assertEqual(child_job["write_scopes"], [])
        self.assertNotIn("WTA003", rules(r))

    def test_job_permission_replaces_workflow_map(self):
        r = analyze(workflow("      - run: echo ok\n", permissions="permissions: write-all\n", job_extra="    permissions: {}\n"))
        self.assertNotIn("WTA003", rules(r))
        self.assertEqual(r["jobs"][0]["declared_permissions"], {})

    def test_missing_local_call_is_incomplete(self):
        r = analyze("on: push\njobs:\n  call:\n    uses: ./.github/workflows/missing.yml\n")
        self.assertTrue(r["incomplete"])

    def test_no_local_caller_is_incomplete(self):
        self.assertTrue(analyze(workflow("      - run: echo ok\n", event="workflow_call"))["incomplete"])

    def test_call_cycle_is_incomplete(self):
        r = analyze_sources({PATH: "on: [push, workflow_call]\njobs:\n  call:\n    uses: ./.github/workflows/ci.yml\n"})
        self.assertTrue(r["incomplete"])

    def test_context_limit(self):
        with patch("wta.analyzer.MAX_CONTEXTS", 1):
            self.assertTrue(scan_repository(Path(__file__).parents[1] / "examples/risky")["incomplete"])

    def test_unknown_step_output_provenance(self):
        r = analyze(workflow("      - run: echo '${{ steps.producer.outputs.result }}'\n"))
        self.assertTrue(r["incomplete"])


class TrustRules(unittest.TestCase):
    def test_checkout_execution_risk(self):
        steps = f"      - uses: actions/checkout@{PIN}\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n      - run: python -m unittest\n"
        self.assertIn("WTA002", rules(analyze(workflow(steps, event="pull_request_target"))))
        self.assertNotIn("WTA002", rules(analyze(workflow(steps))))

    def test_execution_before_checkout_not_correlated(self):
        steps = f"      - run: echo fixture\n      - uses: actions/checkout@{PIN}\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n"
        self.assertNotIn("WTA002", rules(analyze(workflow(steps, event="pull_request_target"))))

    def test_echo_is_not_workspace_execution(self):
        steps = f"      - uses: actions/checkout@{PIN}\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n      - run: echo fixture\n"
        self.assertNotIn("WTA002", rules(analyze(workflow(steps, event="pull_request_target"))))

    def test_command_positions_and_quoted_literals(self):
        self.assertFalse(may_execute_workspace('echo "text; npm test"'))
        self.assertFalse(may_execute_workspace('# npm test\necho harmless'))
        for code in ('echo ready && npm test', 'echo ready\npython test.py', 'FOO=bar ./build.sh'):
            self.assertTrue(may_execute_workspace(code), code)

    def test_default_base_checkout_not_reported(self):
        steps = f"      - uses: actions/checkout@{PIN}\n      - run: echo fixture\n"
        self.assertNotIn("WTA002", rules(analyze(workflow(steps, event="pull_request_target"))))

    def test_false_conditions_skip_jobs_and_steps(self):
        steps = "      - if: false\n        run: echo '${{ github.event.issue.title }}'\n"
        self.assertFalse(analyze(workflow(steps))["findings"])
        self.assertFalse(analyze(workflow("      - run: echo '${{ github.event.issue.title }}'\n", job_extra="    if: false\n"))["findings"])

    def test_unknown_condition_is_not_assumed_safe(self):
        r = analyze(workflow("      - run: echo '${{ github.event.issue.title }}'\n", job_extra="    if: github.actor == 'maintainer'\n"))
        self.assertIn("WTA001", rules(r))
        self.assertTrue(r["findings"][0]["capabilities"]["conditions_present"])

    def test_pinning_and_digests(self):
        for ref in ("actions/checkout@v4", "owner/repo@main", "docker://image:latest"):
            self.assertTrue(mutable_reference(ref))
        for ref in ("actions/checkout@" + PIN, "./local", "docker://image@sha256:" + "a" * 64):
            self.assertFalse(mutable_reference(ref))

    def test_remote_secret_inheritance(self):
        r = analyze("on: push\njobs:\n  call:\n    uses: example/fixture/.github/workflows/ci.yml@main\n    secrets: inherit\n")
        self.assertEqual(rules(r), {"WTA004", "WTA007"})
        self.assertTrue(r["notes"])

    def test_self_hosted_external_trigger(self):
        text = workflow("      - run: echo fixture\n").replace("ubuntu-latest", "[self-hosted, linux]")
        self.assertIn("WTA005", rules(analyze(text)))
        self.assertNotIn("WTA005", rules(analyze(text.replace("pull_request", "push"))))

    def test_artifact_order_candidate(self):
        r = analyze(workflow(f"      - uses: actions/download-artifact@{PIN}\n      - run: python build.py\n", event="workflow_run"))
        self.assertIn("WTA006", rules(r))
        self.assertIn("not proven", r["findings"][0]["message"])

    def test_hardened_fixture_no_findings(self):
        r = scan_repository(Path(__file__).parents[1] / "examples/hardened")
        self.assertFalse(r["incomplete"])
        self.assertEqual(r["findings"], [])

    def test_unknown_default_permissions_explicit(self):
        r = analyze(workflow("      - run: echo ok\n", permissions=""))
        self.assertEqual(r["jobs"][0]["declared_permissions"], "repository defaults unknown")

    def test_invalid_unicode_and_symlink_workflows(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / ".github/workflows"; d.mkdir(parents=True)
            (d / "invalid.yml").write_bytes(b"\xff\xfe")
            (d / "linked.yml").symlink_to(d / "invalid.yml")
            r = scan_repository(tmp)
            self.assertTrue(r["incomplete"])
            self.assertEqual(len(r["files_analyzed"]), 0)


if __name__ == "__main__":
    unittest.main()
