# Workflow Trust Auditor

### A pull-request title should stay data. Follow what happens when it becomes code.

[![Verify](https://github.com/andrsbv/workflow-trust-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/andrsbv/workflow-trust-auditor/actions/workflows/ci.yml)

A suspicious expression is only the beginning of a CI security review. The value may travel through a reusable workflow, enter two local actions, inherit permissions and finally land in a shell script. **Workflow Trust Auditor keeps that route visible.**

An offline analyzer for maintainers reviewing GitHub Actions changes. Inspect a separate evidence path for each local call, see the surrounding declared capabilities, and compare a correction against a reviewed baseline. Export the same evidence as HTML, JSON or SARIF code flows. Results are static review candidates; runtime exploitability requires further investigation.

[Full rule report](https://andrsbv.github.io/andrsbv/demos/workflow-trust-auditor.html) · [How the analysis works](docs/analysis.md) · [Español](docs/README.es.md) · [Contribute](CONTRIBUTING.md)

Python 3.11+ · PyYAML · MIT · Experimental release **0.2.0**

[**Explore the before/after casebook →**](https://andrsbv.github.io/andrsbv/demos/workflow-trust-casebook/index.html)

One pull-request title, four files, three local calls: inspect a modeled injection candidate, change how the final shell step receives the value, and compare the generated reports. The casebook is built from checked-in fixtures and verified in CI. It does not execute workflows in your browser.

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

Open `report.html` locally. The risky fixture is synthetic and lives under `examples/`, outside the repository's executable workflow directory. **Do not install it as a real workflow.** The scanner reads YAML; it never runs jobs, shells, actions or fixtures. Installing dependencies may contact a package registry; analysis itself is offline.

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

| Exit | Meaning |
| --- | --- |
| 0 | Analysis completed within scope; the selected gate did not trigger |
| 1 | New findings met the opt-in `--fail-on` threshold |
| 2 | Input/output error or incomplete analysis |

Reports refuse to overwrite a file unless `--force` is given, and reject symlink output. A zero exit is not a safety verdict.

## Scope before confidence

This is a focused experimental analyzer, not a full GitHub Actions expression engine or shell interpreter. It analyzes literal `./` action paths in the supplied checkout, preserving call-specific inputs and inherited environment bindings. It does not evaluate conditionals, inspect remote action bodies, interpret JavaScript/Docker action internals, trace arbitrary outputs, model dynamic environment-file writes, expand matrices, validate cloud OIDC trust policies or prove runtime exploitability. Expression-valued action defaults and unsupported local action types cause incomplete coverage. It can over-report safe expressions containing untrusted references and miss unregistered command wrappers or dynamic paths. Read [analysis.md](docs/analysis.md) before using a gate.

Existing tools such as [actionlint](https://github.com/rhysd/actionlint), [zizmor](https://github.com/zizmorcore/zizmor) and [GitHub's Actions CodeQL analysis](https://blog.github.com/security/application-security/how-to-secure-your-github-actions-workflows-with-codeql/) cover broader or different ground. This project focuses on inspectable local call contexts, paired examples and portable evidence reports. Use it as a complementary review aid.

## Develop

**102 tests** cover the existing rules and 48 new composite-flow, ordering, filesystem and reporting regressions. Test counts are not a precision/recall benchmark.

```bash
python -m unittest discover -s tests -v
workflow-trust . --fail-on medium
```

See [verification](docs/verification.md), [security policy](SECURITY.md) and [roadmap](ROADMAP.md). Contributions should include both a risky example and its corrected counterpart.

Independent community software by [andrsbv](https://github.com/andrsbv), licensed under [MIT](LICENSE). No affiliation with GitHub or any employer is implied.
