import argparse
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

from . import __version__
from .analyzer import scan_repository
from .parser import InputError, read_file
from .report import apply_baseline, html_report, sarif_report, text_report, visible


def _baseline_object(pairs):
    """Reject ambiguous JSON before the decoder discards duplicate keys."""
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key in baseline JSON")
    return obj


def _replace_report(path, text):
    """Keep the previous report available until the replacement is complete."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(mode):
            raise InputError("refusing symlink output")
        if not stat.S_ISREG(mode):
            raise InputError("report output must be a regular file")
        if not os.access(path, os.W_OK):
            raise PermissionError("report output is read-only")

    # Keep staging and destination on one filesystem. Close before renaming
    # so that replacement also works on platforms with exclusive open files.
    staged = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=Path(path).parent, prefix=".wta-", delete=False
    )
    try:
        with staged as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged.name, path)
    except BaseException:
        Path(staged.name).unlink(missing_ok=True)
        raise


def write_report(path, text, force=False):
    if force:
        return _replace_report(path, text)
    if Path(path).is_symlink():
        raise InputError("refusing symlink output")
    # Exclusive creation is the no-overwrite guarantee, even with two writers.
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | os.O_EXCL, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InputError("report output must be a regular file")
        with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as stream:
            stream.write(text)
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline, evidence-first GitHub Actions trust-boundary review")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("repository", help="local repository root containing .github/workflows")
    parser.add_argument("--format", choices=("text", "json", "sarif", "html"), default="text")
    parser.add_argument("--output", "-o")
    parser.add_argument("--force", action="store_true", help="replace an existing regular report file")
    parser.add_argument("--baseline", help="reviewed JSON report; gate only findings not present in it")
    parser.add_argument("--fail-on", choices=("none", "medium", "high"), default="none")
    args = parser.parse_args(argv)
    try:
        result = scan_repository(args.repository)
        if args.baseline:
            baseline = read_file(args.baseline, 8 * 1024 * 1024)
            apply_baseline(result, json.loads(baseline, object_pairs_hook=_baseline_object))
        if args.format == "json":
            output = json.dumps(result, indent=2, ensure_ascii=True) + "\n"
        elif args.format == "sarif":
            output = json.dumps(sarif_report(result), indent=2, ensure_ascii=True) + "\n"
        else:
            output = (html_report if args.format == "html" else text_report)(result)
        if args.output:
            write_report(args.output, output, args.force)
        else:
            sys.stdout.write(output)
        if result["incomplete"]:
            return 2
        threshold = {"none": 99, "medium": 1, "high": 2}[args.fail_on]
        return int(any({"medium": 1, "high": 2}[f["severity"]] >= threshold and f["baseline_state"] == "new" for f in result["findings"]))
    except (OSError, InputError, ValueError, RecursionError) as exc:
        message = str(exc) if isinstance(exc, (InputError, ValueError)) and not isinstance(exc, json.JSONDecodeError) else type(exc).__name__
        print("workflow-trust: " + visible(message), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
