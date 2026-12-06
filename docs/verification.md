# Verification record

Initial local verification: Python 3.12, PyYAML 6.0.3.

- 54 unit/integration tests passed, covering nested input flow, permission ceilings, safe counterparts, parser bounds, output escaping, baseline behavior and CLI failures.
- Synthetic risky fixture: three workflows, four job contexts and two local calls. Its HTML/JSON reports are reproducible from source.
- Hardened fixture: no findings within documented scope.
- The built wheel was installed in a separate virtual environment using the host's existing PyYAML. Its installed CLI ran from outside the source directory: version, hardened gate and risky JSON report (seven findings). This checks packaging, not clean dependency resolution.
- Generated HTML passed a JavaScript syntax check and its inline-script CSP digest matched the script bytes.

CI is configured for Python 3.11–3.14. Read the Actions run for the relevant commit to distinguish configured checks from completed remote results. This record makes no real-world accuracy, formal soundness, exploitability or independent audit claim.
