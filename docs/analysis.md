# Analysis model and limitations

## Pipeline

1. Read direct `.github/workflows/*.yml` and `*.yaml` files. Load `action.yml`/`action.yaml` metadata only when a supported local action call is reached.
2. Preflight YAML events, then compose nodes with PyYAML `BaseLoader`. Convert strings, sequences and mappings while retaining source-line locations. Do not instantiate YAML objects.
3. Start from workflows with external triggers. Resolve local `jobs.<id>.uses` calls using an input-provenance environment and a call stack.
4. Track selected event references through `with` inputs and workflow/job/step `env` scopes. Descend into local composite steps with a fresh input namespace, inherited environment bindings and the same job/event/permission context. Step overrides remain local.
5. Inspect registered executable sinks and correlate selected step ordering. Export findings, job contexts, local call edges, errors and coverage notes.

The YAML node line is reported, not a character-perfect location inside a multiline script. Job IDs and paths are retained; raw `run` bodies and secret values are not copied into reports.

## Supported sources and sinks

Sources include selected PR title/body/head references, issue title/body, comment/review bodies, head-commit message/author fields and workflow-run head branch. Literal single-quoted bracket property access is normalized. Local reusable inputs and expression references to environment bindings preserve provenance. A normal shell variable such as `$TITLE` is not itself an expression sink.

Sinks: `run` and `actions/github-script`'s `with.script`. The scanner recognizes references syntactically. It does not evaluate GitHub expressions; comparisons, predicates and string transformations can produce false positives. Source availability under a particular event is not proven. Escaping via `toJSON` is not treated as a universal sanitizer.

`needs`/`steps` references in scripts or local-call inputs are unresolved and make the scan incomplete; outputs are not modeled. Undefined expression references to `env` or `inputs` in those positions also produce incomplete coverage. Dynamic bracket indices, matrices, arbitrary aliases and outputs of remote actions are not resolved.

## Local composite actions

Literal `./` action paths are resolved from the repository root, including inside another composite. Only referenced metadata is opened. Both `action.yml` and `action.yaml` are accepted; if both exist in a directory the target is ambiguous and the scan is incomplete. Path traversal, absolute/dynamic paths, Windows-style separators, symbolic links and special files are rejected. Unreferenced action metadata is not coverage.

A composite gets its own explicitly passed input bindings. Parent reusable/composite inputs are not inherited by name. Declared inputs without a supplied value use a literal default or the empty value; `required: true` alone does not make GitHub reject a missing action input. Expression-valued defaults are outside this model and produce incomplete coverage. Inputs do not automatically become `INPUT_*` environment variables in composite actions.

Workflow/job/caller-step environment bindings are inherited. Each inner step can override them; these overrides do not leak into sibling or parent steps. Selected unresolved references in environment declarations now produce incomplete coverage, even if the variable is unused. This conservatively avoids silently treating an unresolved output as clean data. The analyzer does not interpret writes to `GITHUB_ENV`, `GITHUB_OUTPUT`, shell variables, arbitrary scripts or action outputs.

Local `node*`/Docker action bodies and `$/` self-repository references require manual review and produce incomplete coverage. Remote action bodies remain outside scope; only their references and registered sinks are inspected. Conditions other than literal false remain unevaluated.

Checkout/artifact ordering state is shared through supported composite steps in the same job, then discarded at the job boundary. A checkout inside a composite can therefore precede a parent step. This follows the static step sequence; it does not establish runtime reachability, which checkout path was used or whether the scanned metadata matches code on the runner.

JSON schema v1 gains `calls[].kind = composite_action` for these edges, a step identity and an extended call context. Existing reusable-workflow edges remain compatible. Action metadata appears in `files_analyzed`, and findings/SARIF locations point to the actual metadata file. Repeated calls retain separate contexts and baseline fingerprints.

## Trust and privileges

Token metadata is a **declared configuration model**, not the actual granted token. Job-level permissions replace workflow-level permissions; local called workflows cannot increase the modeled caller ceiling. Unspecified repository defaults remain unknown. `id-token: write` is only an OIDC-token request capability, not evidence of access to a cloud account.

Secret references are recorded as a boolean, not fetched. The scanner does not determine whether referenced secrets exist, which event releases them, whether a credential is usable, or whether environment approvals block a path. A `needs` relationship is not treated as automatic secret or data propagation. Permissions do not flow between independent jobs.

Only literal `if: false` and `${{ false }}` branches are skipped. Other job/step conditions are not evaluated and can make an apparent path unreachable. Review findings in context.

## Execution correlations

WTA002 requires an explicit checkout reference to selected PR-head or workflow-run fields, followed by a local action or a registered command position in the same job. The command model uses shell tokenization for a small registry: Python/Node/package/build tools and shell interpreters, or a relative `./` executable. Comments and quoted command names printed by `echo` are excluded. It is not a shell AST: custom wrappers, absolute executable paths, aliases, PowerShell grammar and dynamic commands can be missed.

Checkout paths and working directories are not resolved. A local action is inspected as it appears in the supplied stable checkout, not as proof of its runtime revision after other checkout or file-writing steps. A later checkout is not assumed to erase every earlier checkout path. WTA006 uses the same execution-candidate registry after `actions/download-artifact` in a `workflow_run` context. Neither rule proves which file was executed. Remote reusable workflows are inspected only at the call site; their bodies are not fetched.

## Bounds and incomplete coverage

- 100 workflow/action metadata files combined, 256 KiB per file, 4 MiB accepted source total. Referenced metadata counts against the same budget; cached files are counted once.
- 20,000 YAML events per file; nesting depth 40.
- 8 combined workflow/action stack entries, 256 analyzed workflow/action contexts, 2,000 findings. Repeated action calls consume separate contexts.
- 64 provenance candidates per expression. Exceeding a bound produces an incomplete report.
- Aliases, explicit tags, merge keys, duplicate keys and multiple documents are rejected. Some valid GitHub workflows therefore require manual review.
- Symlinked roots/workflow directories/files and non-regular workflow files are rejected. Concurrent replacement of ancestor directories is outside scope; scan a stable checkout in an isolated environment.

This is not a complete GitHub workflow schema validator. Unknown schema fields or unsupported execution mechanisms may receive no finding. Zero findings is not proof that a workflow is secure.

## Fingerprints and baselines

Fingerprints include rule, file, job, step ID (or index), call context and evidence-message identities. Line numbers are excluded. Inserting comments preserves identity; renaming a job/file, changing a step ID or inserting unnamed steps may create a new identity. Baselines must be complete schema-v1 reports. Resolution is only reported after a complete current scan. There is no in-source suppression syntax.

## Primary references

- [GitHub: secure use](https://docs.github.com/en/actions/reference/security/secure-use)
- [GitHub: script injections](https://docs.github.com/en/actions/concepts/security/script-injections)
- [GitHub: workflow syntax and permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
- [GitHub: reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows)
- [GitHub: workflow events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)
- [GitHub: action metadata and composite inputs](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax)
- [PyYAML node composition and loaders](https://pyyaml.org/wiki/PyYAMLDocumentation)

These sources describe platform behavior. Detection choices and limitations above belong to this project and are not endorsed by those organizations.
