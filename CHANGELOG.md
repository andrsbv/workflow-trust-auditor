# Changelog

## Unreleased

- Reject ambiguous baseline JSON and invalid schema or fingerprint types before comparing findings or replacing reports.
- Save `--force` output to a private temporary file and replace the destination after writing and syncing it. A failed write leaves the previous report available. Other hard links retain the previous contents.

## 0.2.0 — 2026-12-10

- Follow explicit inputs through nested local composite actions, with independent input namespaces and inherited environment scopes.
- Preserve job/event/permission context and modeled checkout/artifact ordering across composite calls.
- Load only referenced action metadata under shared byte/file/context bounds; report missing, ambiguous, unsupported and cyclic targets as incomplete.
- Make selected unresolved references in environment declarations explicit coverage gaps.
- Add 48 regression tests (102 total) and a generated, CI-checked four-file before/after casebook.

Existing rule IDs and schema-v1 reusable-workflow fields remain stable. New composite edges add a kind and step identity; reports now include analyzed action metadata. This remains static review software, not a runtime exploitability verdict.

## 0.1.0

Initial community release: local call-context and input-provenance analysis, seven review rules, bounded YAML parsing, declared token permissions, JSON/HTML/SARIF evidence reports, opt-in baseline gates and paired synthetic fixtures.
