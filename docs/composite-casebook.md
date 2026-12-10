# Case 01: one input across four files

[Open the interactive casebook](https://andrsbv.github.io/andrsbv/demos/workflow-trust-casebook/index.html).

This case follows a synthetic pull-request title through a reusable workflow, a local relay action and a local renderer action. It answers a focused review question: does a selected event value become part of an inline shell script?

```mermaid
flowchart TD
    A["entry.yml: PR title"] --> B["review.yml: reusable input"]
    B --> C["relay/action.yml: explicit forwarding"]
    C --> D["render/action.yml: shell boundary"]
```

The risky renderer interpolates an expression into the script:

```yaml
- id: render
  shell: bash
  run: printf '%s\n' "${{ inputs.title }}"
```

The corrected renderer uses the environment to supply data:

```yaml
- id: render
  shell: bash
  env:
    TITLE: ${{ inputs.title }}
  run: printf '%s\n' "$TITLE"
```

The second pattern changes where interpolation occurs. The shell receives the value through a quoted variable; this fixture does not use `eval` or otherwise execute its contents. See [GitHub's secure-use guidance](https://docs.github.com/en/actions/reference/security/secure-use).

## Reproduce

From the project root after installation:

```bash
workflow-trust examples/composite/risky --format json --output before.json
workflow-trust examples/composite/hardened --baseline before.json --format html --output after.html
python scripts/build_casebook.py --check
```

Open `after.html`. The gate is optional: `--fail-on high` exits `1` for the risky case, while the corrected case exits `0`. Both variants contain four analyzed files and three local call edges. The risky case has exactly one WTA001 candidate; the corrected case has zero findings and one resolved prior fingerprint. No baseline is accepted automatically by the tool.

Fixtures live under `examples/composite/`, outside the executable `.github/workflows` directory. They are read, never executed by the generator or scanner. They contain no attacker payloads, credentials or real incident data; do not install the risky fixture as a production workflow.

## What the case does not establish

The result concerns one syntactic route under the documented static model. It does not prove arbitrary workflows safe, measure detection precision, resolve runtime conditions, inspect remote action internals, follow dynamic environment-file writes, or establish that checked-out action code matches the supplied source tree. Unsupported local action metadata produces incomplete coverage rather than an implied clean result.

The generator scans both checked-in variants, applies the baseline, asserts the expected findings and produces five deterministic HTML/JSON artifacts. CI uses `--check` to fail if those artifacts drift from the fixtures or analyzer. The public portfolio mirrors these generated files.
