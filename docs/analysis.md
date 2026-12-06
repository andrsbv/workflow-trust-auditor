# Analysis model and limitations

## Pipeline

1. Read only direct `.github/workflows/*.yml` and `*.yaml` files in a local repository.
2. Preflight YAML events, then compose nodes with PyYAML `BaseLoader`. Convert strings, sequences and mappings while retaining source-line locations. Do not instantiate YAML objects.
3. Start from workflows with external triggers. Resolve local `jobs.<id>.uses` calls using an input-provenance environment and a call stack.
4. Track a bounded union of selected event references through `with` inputs and workflow/job/step `env` scopes. Step overrides replace parent bindings.
5. Inspect registered executable sinks and correlate selected step ordering. Export findings, job contexts, local call edges, errors and coverage notes.

The YAML node line is reported, not a character-perfect location inside a multiline script. Job IDs and paths are retained; raw `run` bodies and secret values are not copied into reports.

## Supported sources and sinks

Sources include selected PR title/body/head references, issue title/body, comment/review bodies, head-commit message/author fields and workflow-run head branch. Literal single-quoted bracket property access is normalized. Local reusable inputs and expression references to environment bindings preserve provenance. A normal shell variable such as `$TITLE` is not itself an expression sink.

Sinks: `run` and `actions/github-script`'s `with.script`. The scanner recognizes references syntactically. It does not evaluate GitHub expressions; comparisons, predicates and string transformations can produce false positives. Source availability under a particular event is not proven. Escaping via `toJSON` is not treated as a universal sanitizer.

`needs`/`steps` references in scripts or local-call inputs are unresolved and make the scan incomplete; outputs are not modeled. Undefined expression references to `env` or `inputs` in those positions also produce incomplete coverage. Dynamic bracket indices, matrices, composite-action internals, arbitrary aliases and outputs of remote actions are not resolved.

## Trust and privileges

Token metadata is a **declared configuration model**, not the actual granted token. Job-level permissions replace workflow-level permissions; local called workflows cannot increase the modeled caller ceiling. Unspecified repository defaults remain unknown. `id-token: write` is only an OIDC-token request capability, not evidence of access to a cloud account.

Secret references are recorded as a boolean, not fetched. The scanner does not determine whether referenced secrets exist, which event releases them, whether a credential is usable, or whether environment approvals block a path. A `needs` relationship is not treated as automatic secret or data propagation. Permissions do not flow between independent jobs.

Only literal `if: false` and `${{ false }}` branches are skipped. Other job/step conditions are not evaluated and can make an apparent path unreachable. Review findings in context.

## Execution correlations

WTA002 requires an explicit checkout reference to selected PR-head or workflow-run fields, followed by a local action or a registered command position in the same job. The command model uses shell tokenization for a small registry: Python/Node/package/build tools and shell interpreters, or a relative `./` executable. Comments and quoted command names printed by `echo` are excluded. It is not a shell AST: custom wrappers, absolute executable paths, aliases, PowerShell grammar and dynamic commands can be missed.

Checkout paths and working directories are not resolved. A later checkout is not assumed to erase every earlier checkout path. WTA006 uses the same execution-candidate registry after `actions/download-artifact` in a `workflow_run` context. Neither rule proves which file was executed. Remote reusable workflows are inspected only at the call site; their bodies are not fetched.

## Bounds and incomplete coverage

- 100 workflow files, 256 KiB per file, 4 MiB accepted source total.
- 20,000 YAML events per file; nesting depth 40.
- 8 nested local calls, 256 analyzed workflow contexts, 2,000 findings.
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
- [PyYAML node composition and loaders](https://pyyaml.org/wiki/PyYAMLDocumentation)

These sources describe platform behavior. Detection choices and limitations above belong to this project and are not endorsed by those organizations.
