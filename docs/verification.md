# Verification record

## Report replacement

Run `python -m unittest discover -s tests -p test_output.py -v` in a checkout. All cases use temporary directories.

- A reader at the replacement boundary sees the previous report at the destination and a complete UTF-8 file ready for publication.
- Encoding, sync and replacement errors preserve the previous bytes. The CLI returns 2 for a failed publication in text, JSON, HTML and SARIF.
- A second hard link keeps the previous contents. On POSIX, the replacement drops group and other permissions.
- These checks assume a stable, trusted output directory and a filesystem with atomic replacement. They cover handled failures. They do not simulate a machine crash, guarantee directory durability after power loss or serialize concurrent writers.

## Version 0.2.0 — 2026-12-10

Local checks used Python 3.12.16 and the existing PyYAML installation.

- **102 tests passed**: the 54 prior checks plus 48 composite-flow, ordering, metadata-loading, filesystem and report regressions. Package and generator compilation passed.
- New case: four analyzed files, two job contexts, three local calls, exactly one WTA001 candidate before the targeted change, zero afterward and one resolved baseline fingerprint. Both scans completed within scope.
- `python scripts/build_casebook.py --check` verified all five generated casebook/report artifacts match the current fixtures and analyzer.
- The installed wheel was exercised outside the source directory in a separate virtual environment using host-provided PyYAML. The risky composite gate returned `1`, and the hardened gate returned `0`. This validates packaging, not independent clean dependency resolution.
- The repository's own workflow and both hardened fixtures passed the configured medium gate. The original risky example still produces seven findings and two local reusable calls.
- GitHub Actions passed all four Python 3.11–3.14 jobs for implementation commit `68bef386`: [CI run](https://github.com/andrsbv/workflow-trust-auditor/actions/runs/48641980589). Each job ran all 102 tests, verified generated-casebook consistency and passed the repository and hardened-fixture CLI gates.
- The [published casebook](https://andrsbv.github.io/andrsbv/demos/workflow-trust-casebook/index.html) was reviewed in Chromium: the before/after controls switch between one and zero candidates, the corrected report displays one resolved prior fingerprint, and its report link and return navigation work. The code panel and report links were visually inspected. This is not cross-browser or full accessibility certification.

The suite does not measure real-world precision/recall or prove runtime exploitability. No independent security audit or live target execution was performed.

## Earlier 0.1.0 checks

Initial local verification: Python 3.12, PyYAML 6.0.3.

- 54 unit/integration tests passed, covering nested input flow, permission ceilings, safe counterparts, parser bounds, output escaping, baseline behavior and CLI failures.
- Synthetic risky fixture: three workflows, four job contexts and two local calls. Its HTML/JSON reports are reproducible from source.
- Hardened fixture: no findings within documented scope.
- The built wheel was installed in a separate virtual environment using the host's existing PyYAML. Its installed CLI ran from outside the source directory: version, hardened gate and risky JSON report (seven findings). This checks packaging, not clean dependency resolution.
- Generated HTML passed a JavaScript syntax check and its inline-script CSP digest matched the script bytes.

GitHub Actions passed all four Python 3.11–3.14 jobs for implementation commit `4147f4d`: [CI run](https://github.com/andrsbv/workflow-trust-auditor/actions/runs/47592071100). Each job installed the package, ran the tests, scanned the repository's own workflow and verified both fixture gates.

The published HTML report was reviewed in Chromium: layout, WTA001 search (one of seven findings), medium-priority filter (four), combined empty results, unchanged-baseline filter, capability expansion and reset to seven findings. This is not cross-browser or full accessibility certification.

Read the Actions run for the relevant commit when verifying later changes. This record makes no real-world accuracy, formal soundness, exploitability or independent audit claim.
