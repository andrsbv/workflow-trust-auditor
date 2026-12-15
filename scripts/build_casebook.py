"""Build the offline casebook and verify the downloadable patch on a temporary copy."""
import argparse
import base64
import difflib
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from wta import __version__
from wta.analyzer import scan_repository
from wta.report import apply_baseline, html_report


FIXTURES = ROOT / "examples/composite"
ASSETS = ROOT / "scripts/casebook"
ROUTE = [
    ("entry", ".github/workflows/entry.yml", "untrusted event field:"),
    ("review", ".github/workflows/review.yml", "expression reference: inputs."),
    ("relay", ".github/actions/relay/action.yml", "expression reference: inputs."),
    ("render", ".github/actions/render/action.yml", "data interpolated into executable script"),
]


def files_for_trace(evidence):
    """Include only the four public example files. Line numbers come from the scan."""
    files = []
    for key, path, prefix in ROUTE:
        line = next(t["line"] for t in evidence
                    if t["path"] == path and t["message"].startswith(prefix))
        old = (FIXTURES / "risky" / path).read_text(encoding="utf-8")
        new = (FIXTURES / "hardened" / path).read_text(encoding="utf-8")
        assert 1 <= line <= len(old.splitlines())
        assert (old != new) == (key == "render")
        files.append(dict(key=key, path=path, line=line, old=old, new=new))
    return files


def patch_for(file):
    path = "examples/composite/risky/" + file["path"]
    return "".join(difflib.unified_diff(
        file["old"].splitlines(keepends=True), file["new"].splitlines(keepends=True),
        fromfile="a/" + path, tofile="b/" + path,
    ))


def verify_patch(patch, expected):
    """Apply in isolation, compare every file and re-run the static analyzer."""
    def contents(folder):
        return {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}

    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / "examples/composite/risky"
        shutil.copytree(FIXTURES / "risky", target)
        subprocess.run(["git", "apply", "-"], input=patch.encode(), cwd=folder, check=True)
        assert contents(target) == contents(FIXTURES / "hardened"), "Patch differs from fixture"
        assert scan_repository(target) == expected, "Patched example must match the corrected scan"


def render(before, after):
    files = files_for_trace(before["findings"][0]["trace"])
    last = files[-1]
    patch = patch_for(last)
    verify_patch(patch, after)
    # The viewer highlights only the changed lines of this single replacement.
    changes = [part for part in difflib.SequenceMatcher(
        None, last["old"].splitlines(), last["new"].splitlines()
    ).get_opcodes() if part[0] != "equal"]
    assert len(changes) == 1
    op, i, end, j, new_end = changes[0]
    assert op == "replace" and i == j == last["line"] - 1 and end == i + 1
    data = dict(files=files, patch=patch, additions=new_end-j,
                before=len(before["findings"]), after=len(after["findings"]))
    compact = json.dumps(data, ensure_ascii=True, separators=(",", ":")).replace("<", r"\u003c")
    script = "const example = " + compact + ";\n" + (ASSETS / "ui.js").read_text(encoding="utf-8")
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    return ((ASSETS / "index.html").read_text(encoding="utf-8")
            .replace("@@HASH@@", digest).replace("@@VERSION@@", __version__)
            .replace("@@STYLE@@", (ASSETS / "type.css").read_text(encoding="utf-8") + "\n" + (ASSETS / "style.css").read_text(encoding="utf-8"))
            .replace("@@SCRIPT@@", script))


def outputs():
    before = scan_repository(FIXTURES / "risky")
    after = scan_repository(FIXTURES / "hardened")
    assert not before["incomplete"] and not after["incomplete"], "Coverage regressed"
    assert [f["rule_id"] for f in before["findings"]] == ["WTA001"]
    for result in (before, after):
        assert len(result["files_analyzed"]) == 4 and len(result["calls"]) == 3
    assert not after["findings"]
    pages = {"composite-casebook.html": render(before, after)}
    apply_baseline(after, before)
    assert len(after["resolved"]) == 1
    for name, report in [("composite-risky", before), ("composite-hardened", after),
                         ("demo-report", scan_repository(ROOT / "examples/risky"))]:
        pages[name + ".html"] = html_report(report)
        pages[name + ".json"] = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    return pages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for name, content in outputs().items():
        path = ROOT / "docs" / name
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                raise SystemExit("Stale generated case: " + name)
        else:
            path.write_text(content, encoding="utf-8")
    print("Verified patch, four-file example, resolved fingerprint and sample reports.")


if __name__ == "__main__":
    main()
