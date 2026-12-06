# Verification record

Initial local verification: Python 3.12, PyYAML 6.0.3.

- 54 unit/integration tests passed, covering nested input flow, permission ceilings, safe counterparts, parser bounds, output escaping, baseline behavior and CLI failures.
- Synthetic risky fixture: three workflows, four job contexts and two local calls. Its HTML/JSON reports are reproducible from source.
- Hardened fixture: no findings within documented scope.
- The built wheel was installed in a separate virtual environment using the host's existing PyYAML. Its installed CLI ran from outside the source directory: version, hardened gate and risky JSON report (seven findings). This checks packaging, not clean dependency resolution.
- Generated HTML passed a JavaScript syntax check and its inline-script CSP digest matched the script bytes.

GitHub Actions passed all four Python 3.11–3.14 jobs for implementation commit `4147f4d`: [CI run](https://github.com/andrsbv/workflow-trust-auditor/actions/runs/47592071100). Each job installed the package, ran the tests, scanned the repository's own workflow and verified both fixture gates.

The published HTML report was reviewed in Chromium: layout, WTA001 search (one of seven findings), medium-priority filter (four), combined empty results, unchanged-baseline filter, capability expansion and reset to seven findings. This is not cross-browser or full accessibility certification.

Read the Actions run for the relevant commit when verifying later changes. This record makes no real-world accuracy, formal soundness, exploitability or independent audit claim.
