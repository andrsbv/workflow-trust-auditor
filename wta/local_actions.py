"""Load only referenced local action metadata within a stable repository root."""
from pathlib import Path, PurePosixPath

from .parser import InputError, parse, read_file

MAX_FILES = 100
MAX_TOTAL_BYTES = 4 * 1024 * 1024


def action_directory(uses):
    if not isinstance(uses, str) or not uses.startswith("./") or "${{" in uses:
        raise InputError("local action path must be a literal ./ repository-relative directory")
    value = uses[2:]
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\\" in value or ":" in value or any(ord(c) < 32 for c in value):
        raise InputError("local action path traversal or unsupported path rejected")
    return path


class ActionCatalog:
    def __init__(self, files, root=None):
        self.files = dict(files)
        self.root = Path(root) if root is not None else None
        self.cache = {}
        self.size = sum(len(v.encode("utf-8")) for v in files.values())

    def get(self, directory):
        names = [(directory / name).as_posix() for name in ("action.yml", "action.yaml")]
        if self.root is not None:
            current = self.root
            if current.is_symlink():
                raise InputError("symlinked repository rejected")
            for part in directory.parts:
                current /= part
                if current.is_symlink():
                    raise InputError("symlinked local action directory rejected")
            candidates = [name for name in names if (self.root / name).exists() or (self.root / name).is_symlink()]
        else:
            candidates = [name for name in names if name in self.files]
        if len(candidates) != 1:
            raise InputError("local action metadata is missing or ambiguous (action.yml/action.yaml)")
        name = candidates[0]
        if name in self.cache:
            return self.cache[name]
        if name not in self.files:
            if len(self.files) >= MAX_FILES:
                raise InputError("combined workflow/action file limit exceeded")
            text = read_file(self.root / name)
            size = len(text.encode("utf-8"))
            if self.size + size > MAX_TOTAL_BYTES:
                raise InputError("combined workflow/action input exceeds 4 MiB")
            self.files[name] = text
            self.size += size
        try:
            self.cache[name] = parse(self.files[name], name, kind="action")
        except InputError as exc:
            raise InputError("local metadata " + name + ": " + str(exc)) from None
        return self.cache[name]
