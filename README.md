# Workflow Trust Auditor

### Follow the data. Review the trust boundary.

[![Verify](https://github.com/andrsbv/workflow-trust-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/andrsbv/workflow-trust-auditor/actions/workflows/ci.yml)

An offline analyzer for GitHub Actions that traces selected event inputs through **local reusable workflows** into script sinks, and correlates privileged events with checkout, execution, runner and token configuration.

Built for maintainers reviewing CI/CD changes. Each finding includes the source location, call context, evidence path and a specific remediation. **Review candidates, not proof of an exploitable vulnerability.**

[Live report](https://andrsbv.github.io/andrsbv/demos/workflow-trust-auditor.html) · [How the analysis works](docs/analysis.md) · [Español](docs/README.es.md) · [Contribute](CONTRIBUTING.md)

Python 3.11+ · PyYAML · MIT · Early release 0.1.0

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

- **Across files:** an event field can flow into a reusable input, through a second local call, into an environment binding and finally an inline script. The report retains those hops.
- **Context matters:** declared workflow/job permissions are combined with the caller's permission ceiling for local calls. Actual repository policies and runtime credentials remain unknown.
- **Order matters:** checkout or artifact download must precede a recognized execution candidate in the same job. An `echo` containing a command name is not treated as that command.
- **Review regressions:** deterministic fingerprints, JSON baselines and opt-in gates distinguish new findings from an existing reviewed inventory.
- **Integrate with tools:** SARIF 2.1.0 includes `codeFlows`; HTML offers search, severity and baseline filters. JSON preserves job inventory and local call edges.
- **Coverage is visible:** malformed input, unresolved local calls, cycles, unsupported aliases and selected unresolved expression provenance produce an incomplete report and exit `2`.

## A concrete review path

The bundled fixture passes a pull-request title from `ci.yml` to `relay.yml`, then `publish.yml`, and interpolates it into `run`. The report identifies the original field and the downstream sink in separate files. The hardened companion passes event data through an environment variable and quotes that variable in the shell.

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

This is a focused first release, not a full GitHub Actions expression engine or shell interpreter. It does not evaluate conditionals, inspect remote actions, trace arbitrary outputs, expand matrices, validate cloud OIDC trust policies or prove runtime exploitability. It can over-report safe expressions containing untrusted references and miss unregistered command wrappers or dynamic paths. Read [analysis.md](docs/analysis.md) before using a gate.

Existing tools such as [actionlint](https://github.com/rhysd/actionlint), [zizmor](https://github.com/zizmorcore/zizmor) and [GitHub's Actions CodeQL analysis](https://blog.github.com/security/application-security/how-to-secure-your-github-actions-workflows-with-codeql/) cover broader or different ground. This project focuses on inspectable local call contexts, paired examples and portable evidence reports. Use it as a complementary review aid.

## Develop

```bash
python -m unittest discover -s tests -v
workflow-trust . --fail-on medium
```

See [verification](docs/verification.md), [security policy](SECURITY.md) and [roadmap](ROADMAP.md). Contributions should include both a risky example and its corrected counterpart.

Independent community software by [andrsbv](https://github.com/andrsbv), licensed under [MIT](LICENSE). No affiliation with GitHub or any employer is implied.
