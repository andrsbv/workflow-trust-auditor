# Composite input case

`risky/` and `hardened/` are synthetic repositories for offline analysis. They have the same entry workflow, reusable workflow and relay action. Only the final renderer changes: expression interpolation versus a quoted environment variable.

Run `python scripts/build_casebook.py --check` from the project root to verify the generated [casebook](../../docs/composite-casebook.md). No fixture jobs, actions or shells are executed. The source locations and expected 1-before/0-after result are reproducible.
