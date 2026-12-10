# Contributing

Install in a virtual environment with `python -m pip install -e .`. Run `python -m unittest discover -s tests -v` and `workflow-trust . --fail-on medium` before proposing a change. Also run `python scripts/build_casebook.py --check`; regenerate the casebook only after reviewing an intentional fixture or renderer change.

A useful detector change includes a minimal synthetic risky workflow, a corrected counterpart, expected evidence locations and a discussion of false positives or gaps. Put fixtures under `examples/` or temporary test directories, never under the real root workflow directory.

Keep rule IDs stable. Explain fingerprint/schema changes before updating fixtures. Do not add network calls, automatic workflow execution, silent suppressions or assertions that a clean scan proves safety.

Please avoid real credentials, private workflow code, internal endpoints or employer data in public issues. Describe security-sensitive issues using the private contact in SECURITY.md.
