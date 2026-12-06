import argparse
import json
import os
from pathlib import Path
import stat
import sys

from . import __version__
from .analyzer import scan_repository
from .parser import InputError, read_file
from .report import apply_baseline, html_report, sarif_report, text_report, visible


def write_report(path, text, force=False):
    if Path(path).is_symlink():
        raise InputError("refusing symlink output")
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= os.O_TRUNC if force else os.O_EXCL
    fd = os.open(path, flags, 0o600)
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
            apply_baseline(result, json.loads(read_file(args.baseline, 8 * 1024 * 1024)))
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
