# Workflow Trust Auditor

Trace a GitHub Actions input from the event that supplied it to the step that uses it. The CLI follows local reusable workflows and composite actions, records the permissions along each path and produces an offline review queue.

[**Trace a pull request title**](https://andrsbv.github.io/andrsbv/demos/workflow-trust-casebook/index.html) · [**Try the review queue**](https://andrsbv.github.io/andrsbv/demos/workflow-trust-auditor.html) · [Analysis model](docs/analysis.md) · [Español](docs/README.es.md)

The example opens at line 11 of a renderer, three calls away from the original pull request. Select a file to see how the field changes names on the way to the renderer. The value path updates when you switch between the original and the patch. Focus the code and press `1` through `4` to jump between files or `D` to return to the patch. Download the patch to reproduce the change from one finding to zero. CI applies the patch to a copy and checks it against the corrected example.

[![Verify](https://github.com/andrsbv/workflow-trust-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/andrsbv/workflow-trust-auditor/actions/workflows/ci.yml)

Python 3.11+ · PyYAML · MIT · Experimental 0.2.0

[**Read the change side by side**](https://andrsbv.github.io/andrsbv/demos/workflow-trust-casebook/#render/split). Press **S** while the source has focus to compare the two versions or **D** for a unified diff. Narrow screens show the original line directly above its replacement.

## Try the paired examples

```bash
git clone https://github.com/andrsbv/workflow-trust-auditor.git
cd workflow-trust-auditor
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
python -m pip install .

workflow-trust examples/risky --format html --output report.html
workflow-trust examples/hardened --fail-on medium
```

Open `report.html` locally. The scanner reads the synthetic YAML fixtures without running their jobs. Keep these examples outside executable workflows.

## Pause a review and come back later

1. Choose a workflow under **Review by file**. The rows show pending counts across the entire report. Search and priority filters narrow the findings below.
2. Use **Next pending** to focus the next open item. In **Pending only**, reviewing an item moves focus forward. **Undo mark** restores the last manual change until a checklist is merged.
3. **Save checklist** includes marks across all filters.
4. Reopen the same report and choose **Load checklist**. Marks merge with current progress. A checklist for a different scan or a different finding order is rejected.

The file contains a format identifier, a SHA-256 digest of the report data and one bit per finding. It omits paths, scripts and job names. Matching the digest checks compatibility only. Use checklists you trust. Marks are personal notes and have no effect on CI, baselines or resolution. The page keeps no persistent browser storage.

## What makes the evidence useful

- **Across files:** an event field can flow into a reusable input, through nested local composite actions, into an environment binding and finally an inline script. The report retains those hops.
- **Context matters:** declared workflow/job permissions are combined with the caller's permission ceiling for local calls. Actual repository policies and runtime credentials remain unknown.
- **Order matters:** checkout or artifact download must precede a recognized execution candidate in the same job, including across supported composite-action calls. An `echo` containing a command name is not treated as that command.
- **Review regressions:** deterministic fingerprints, JSON baselines and opt-in gates distinguish new findings from an existing reviewed inventory.
- **Integrate with tools:** SARIF 2.1.0 includes `codeFlows`; HTML offers search, severity and baseline filters. JSON preserves job inventory and local call edges.
- **Coverage is visible:** malformed input, unresolved local calls, cycles, unsupported aliases and selected unresolved expression provenance produce an incomplete report and exit `2`.

## A concrete review path

The new paired case passes a pull-request title from `entry.yml` to reusable `review.yml`, through a relay action, and into a renderer action. The risky variant interpolates the input into `run`; the corrected variant passes it through `env` and quotes the shell variable. Both scans complete within scope: **one WTA001 candidate before, zero after, one prior fingerprint resolved**.

```bash
workflow-trust examples/composite/risky --format json --output before.json
workflow-trust examples/composite/hardened --baseline before.json --format html --output after.html
python scripts/build_casebook.py --check
```

[Reproduce the case](docs/composite-casebook.md). The original `examples/risky` fixture still demonstrates the wider rule set and nested reusable workflows.

This helps answer: **“What changed, where did this value come from, and which boundary needs a human review?”**

## Rules

| ID | Candidate | Priority |
| --- | --- | --- |
| WTA001 | Event/input/environment expression enters `run` or a registered `github-script` sink | High |
| WTA002 | Event-controlled checkout followed by selected workspace execution in `pull_request_target` or `workflow_run` | High |
| WTA003 | Declared broad `write-all` token request | Medium |
| WTA004 | Remote action/workflow reference or container digest is mutable | Medium |
| WTA005 | A self-hosted label is used for an external-event workflow | High |
| WTA006 | Artifact download precedes selected execution in a `workflow_run` job | Medium |
| WTA007 | A mutable remote reusable workflow receives `secrets: inherit` | High |

Priorities order review effort. They are not CVSS scores. WTA006 observes ordering; it does not prove that artifact contents are executed. A pinned dependency can still contain unsafe code.

## Use a reviewed baseline

```bash
workflow-trust /path/to/repo --format json --output baseline.json
# Review the baseline and commit it only if appropriate for your repository.
workflow-trust /path/to/repo --baseline baseline.json --fail-on high
workflow-trust /path/to/repo --format sarif --output findings.sarif
```

With a baseline, the gate applies to **new** findings. An incomplete scan never claims that absent findings are resolved. Treat baseline changes as security-sensitive review material: accepting a baseline can accept an existing risk. The tool does not modify or suppress findings automatically.

Keep the JSON report as generated. The CLI rejects duplicate keys, a schema version other than the integer `1`, and fingerprints that are not strings of 64 lowercase hexadecimal characters. These input errors return exit code `2` and leave an existing output file intact, even with `--force`.

| Exit | Meaning |
| --- | --- |
| 0 | Analysis completed within scope; the selected gate did not trigger |
| 1 | New findings met the opt-in `--fail-on` threshold |
| 2 | Input/output error or incomplete analysis |

### Replace a saved report

By default, `--output` creates a new file and refuses to overwrite an existing one. For a recurring export into a directory you control, use `--force`.

```bash
workflow-trust examples/hardened --format sarif --output review.sarif --force
```

The CLI writes a private temporary file in the same directory, flushes and syncs it, then replaces the destination. Readers can keep using the old report until the new one is ready. If saving fails, the CLI returns 2 and leaves the old report in place. Other hard links still point to the old contents. On POSIX, the new file has owner-only permissions even if the old one was shared.

Use a stable, writable output directory. The CLI refuses symlinks and special files as destinations. A completed report can still describe an incomplete scan. Check the exit code and coverage before relying on its results. [Replacement tests](tests/test_output.py)

## Scope before confidence

This is a focused experimental analyzer, not a full GitHub Actions expression engine or shell interpreter. It analyzes literal `./` action paths in the supplied checkout, preserving call-specific inputs and inherited environment bindings. It does not evaluate conditionals, inspect remote action bodies, interpret JavaScript/Docker action internals, trace arbitrary outputs, model dynamic environment-file writes, expand matrices, validate cloud OIDC trust policies or prove runtime exploitability. Expression-valued action defaults and unsupported local action types cause incomplete coverage. It can over-report safe expressions containing untrusted references and miss unregistered command wrappers or dynamic paths. Read [analysis.md](docs/analysis.md) before using a gate.

Existing tools such as [actionlint](https://github.com/rhysd/actionlint), [zizmor](https://github.com/zizmorcore/zizmor) and [GitHub's Actions CodeQL analysis](https://blog.github.com/security/application-security/how-to-secure-your-github-actions-workflows-with-codeql/) cover broader or different ground. This project focuses on inspectable local call contexts, paired examples and portable evidence reports. Use it as a complementary review aid.

## Develop

The tests cover call paths, step order, filesystem handling, reproducible reports and checklist compatibility. The casebook check requires Git to replay the patch in a temporary directory.

```bash
python -m unittest discover -s tests -v
workflow-trust . --fail-on medium
```

See [verification](docs/verification.md), [security policy](SECURITY.md) and [roadmap](ROADMAP.md). Contributions should include both a risky example and its corrected counterpart.

Independent community software by [andrsbv](https://github.com/andrsbv), licensed under [MIT](LICENSE). No affiliation with GitHub or any employer is implied.
