# Roadmap

## Shipped in 0.2.0

Local composite-action input tracing, nested calls, inherited environment scopes, cross-action checkout/artifact ordering, bounded referenced-metadata loading, 102 tests, and a generated before/after casebook checked in CI.

## Shipped in 0.1.0

Local reusable-workflow input provenance, environment scopes, a declared permission ceiling, seven review rules, bounded YAML handling, HTML/JSON/SARIF, reviewed baselines and paired fixtures.

## Proposed, not implemented

1. A real GitHub-expression parser with type-sensitive boolean/predicate handling.
2. Workflow/job output propagation with explicit source and sink models.
3. Checkout-path/working-directory tracking and runtime-revision provenance for local action metadata.
4. Support for non-cyclic YAML anchors and aliases with bounded expansion.
5. Richer shell models and a public corpus measuring false positives and missed patterns.
6. Optional explicit repository-policy input, with provenance and no silent assumptions.

Useful first contributions: negative examples for safe expressions, test cases for command boundaries, better Spanish docs and accessible report refinements. More rules are not automatically better coverage.
