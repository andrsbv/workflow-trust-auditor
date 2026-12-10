"""Bounded YAML composition, without executing YAML constructors or workflow code."""
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import yaml
from yaml.events import AliasEvent, CollectionStartEvent, CollectionEndEvent, DocumentStartEvent
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

MAX_BYTES = 262144
MAX_EVENTS = 20000
MAX_DEPTH = 40


class InputError(ValueError):
    pass


@dataclass
class Document:
    path: str
    data: dict
    lines: dict

    def location(self, path=()):
        while path not in self.lines and path:
            path = path[:-1]
        return {"path": self.path, "line": self.lines.get(path, 1)}


def parse(text, path, *, kind="workflow"):
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise InputError("workflow exceeds 256 KiB")
    depth = documents = 0
    try:
        for count, event in enumerate(yaml.parse(text, Loader=yaml.BaseLoader), 1):
            if count > MAX_EVENTS:
                raise InputError("YAML event limit exceeded")
            if isinstance(event, AliasEvent):
                raise InputError("YAML aliases are not analyzed; expand the alias before scanning")
            if getattr(event, "tag", None) is not None:
                raise InputError("explicit YAML tags are not supported")
            if isinstance(event, DocumentStartEvent):
                documents += 1
                if documents > 1:
                    raise InputError("multiple YAML documents are not supported")
            if isinstance(event, CollectionStartEvent):
                depth += 1
                if depth > MAX_DEPTH:
                    raise InputError("YAML nesting limit exceeded")
            if isinstance(event, CollectionEndEvent):
                depth -= 1
        node = yaml.compose(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        # Do not echo YAML source: it could contain a hard-coded credential.
        raise InputError(f"invalid YAML near line {mark.line + 1 if mark else 1}") from None
    lines = {}

    def convert(n, key=()):
        if n is None:
            return None
        lines[key] = n.start_mark.line + 1
        if isinstance(n, ScalarNode):
            return n.value
        if isinstance(n, SequenceNode):
            return [convert(v, key + (i,)) for i, v in enumerate(n.value)]
        if isinstance(n, MappingNode):
            result = {}
            for k, v in n.value:
                if not isinstance(k, ScalarNode):
                    raise InputError("complex YAML keys are unsupported")
                if k.value == "<<" or k.value in result:
                    raise InputError(f"duplicate or merge key near line {k.start_mark.line + 1}")
                result[k.value] = convert(v, key + (k.value,))
            return result
        raise InputError("unsupported YAML node")

    data = convert(node)
    if kind == "action":
        if not isinstance(data, dict) or not isinstance(data.get("runs"), dict):
            raise InputError("expected action metadata with a runs mapping")
        runs = data["runs"]
        if not isinstance(runs.get("using"), str):
            raise InputError("action runs.using must be a string")
        if runs["using"] == "composite":
            inputs = data.get("inputs", {})
            if not isinstance(inputs, dict) or not all(isinstance(v, dict) for v in inputs.values()):
                raise InputError("action inputs must map names to metadata mappings")
            if any("default" in v and not isinstance(v["default"], str) for v in inputs.values()):
                raise InputError("action input defaults must be strings")
            steps = runs.get("steps")
            if not isinstance(steps, list) or not steps:
                raise InputError("composite action requires nonempty runs.steps")
            for step in steps:
                if not isinstance(step, dict) or ("run" in step) == ("uses" in step):
                    raise InputError("composite steps require exactly one of run or uses")
                if "run" in step and (not isinstance(step["run"], str) or not isinstance(step.get("shell"), str) or not step["shell"]):
                    raise InputError("composite run steps require a string script and shell")
                if "uses" in step and not isinstance(step["uses"], str):
                    raise InputError("composite uses must be a string")
        return Document(path, data, lines)
    if not isinstance(data, dict) or not isinstance(data.get("jobs"), dict) or not data["jobs"]:
        raise InputError("expected a workflow mapping with nonempty jobs")
    on = data.get("on")
    if not isinstance(on, (dict, list, str)) or not on:
        raise InputError("missing or invalid workflow triggers")
    if isinstance(on, list) and not all(isinstance(x, str) for x in on):
        raise InputError("trigger lists must contain strings")
    for job in data["jobs"].values():
        if not isinstance(job, dict):
            raise InputError("each job must be a mapping")
        if "uses" in job:
            if not isinstance(job["uses"], str) or "steps" in job:
                raise InputError("invalid reusable-workflow job")
        elif not isinstance(job.get("steps"), list) or not all(isinstance(s, dict) for s in job["steps"]):
            raise InputError("expected a steps list or a reusable-workflow call")
    return Document(path, data, lines)


def read_file(path, max_bytes=MAX_BYTES):
    """No final symlink following; callers also reject symlink parent directories.

    Concurrent replacement of ancestor directories is outside the threat model.
    Use a stable checkout, not a concurrently attacker-modifiable directory.
    """
    path = Path(path)
    if path.is_symlink():
        raise InputError("symlinked workflow rejected")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InputError("workflow is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise InputError("file exceeds the configured byte limit")
        try:
            return data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise InputError("workflow must be UTF-8") from None
    finally:
        os.close(fd)
