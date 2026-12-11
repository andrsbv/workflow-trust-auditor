"""Context-sensitive review of local workflow calls and selected trust boundaries."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex

from . import __version__
from .expressions import environment_bindings, references, sources
from .parser import InputError, parse, read_file
from .local_actions import ActionCatalog, action_directory

SECURE = "https://docs.github.com/en/actions/reference/security/secure-use"
SYNTAX = "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax"
RULES = {
    "WTA001": ("Untrusted expression enters executable script", "high", "Pass data through an environment variable or action input; do not interpolate it into generated script. Quote the shell variable and avoid eval.", "https://docs.github.com/en/actions/concepts/security/script-injections"),
    "WTA002": ("Untrusted checkout followed by execution in a privileged event", "high", "Run untrusted builds in a separate, read-only pull_request workflow. Keep privileged operations isolated from PR-controlled code.", SECURE),
    "WTA003": ("Broad write-all token request", "medium", "Declare only the token scopes needed by each job. Repository policies can further restrict the actual token.", SYNTAX),
    "WTA004": ("Mutable external action or workflow reference", "medium", "Pin an external action/workflow to a reviewed full commit SHA, or a container to its sha256 digest. A pin does not establish that the code is safe.", SECURE),
    "WTA005": ("Self-hosted runner accepts an external-event workflow", "high", "Isolate untrusted jobs on disposable runners. Review runner groups, network access and cleanup; labels alone do not prove isolation.", SECURE),
    "WTA006": ("Privileged workflow downloads an artifact before running commands", "medium", "Review artifact provenance, extraction paths and downstream use. Treat artifacts as data; do not execute their contents in a privileged job.", "https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run"),
    "WTA007": ("All available secrets forwarded to a mutable remote workflow", "high", "Use explicit secret mappings and a reviewed immutable workflow reference. Review the called workflow and its dependencies.", "https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows"),
}
PRIVILEGED = {"pull_request_target", "workflow_run"}
EXTERNAL = PRIVILEGED | {"pull_request", "issue_comment", "issues", "pull_request_review", "pull_request_review_comment"}
FULL_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
FULL_DIGEST = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
MAX_CONTEXTS = 256
MAX_FINDINGS = 2000


def trigger_names(doc):
    on = doc.data["on"]
    return set(on if isinstance(on, (dict, list)) else [on])


def permission_map(value, fallback):
    if value is None:
        return fallback
    if value == "write-all":
        return {"*": "write"}
    if value == "read-all":
        return {"*": "read"}
    if isinstance(value, dict) and all(v in ("none", "read", "write") for v in value.values()):
        return value
    raise InputError("unsupported permissions declaration")


def restrict_permissions(requested, cap):
    if cap is None:
        return requested
    if requested is None:
        return cap
    levels = {"none": 0, "read": 1, "write": 2}
    return {k: min((requested.get(k, requested.get("*", "none")), cap.get(k, cap.get("*", "none"))), key=levels.get)
            for k in sorted(requested.keys() | cap.keys())}


def mutable_reference(uses):
    if not isinstance(uses, str) or uses.startswith("./"):
        return False
    if uses.startswith("docker://"):
        return not FULL_DIGEST.fullmatch(uses.rsplit("@", 1)[-1])
    return not ("@" in uses and FULL_SHA.fullmatch(uses.rsplit("@", 1)[-1]))


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def is_false(value):
    return isinstance(value, str) and value.strip().lower() in {"false", "${{ false }}"}


def may_execute_workspace(code):
    """Recognize selected command positions; do not treat echo text as execution.

    This is not a shell interpreter. Unknown wrappers and dynamic commands are outside scope.
    """
    if not isinstance(code, str):
        return False
    lexer = shlex.shlex(code, posix=True, punctuation_chars=";&|()\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    commands = {"python", "python3", "node", "npm", "npx", "pnpm", "yarn", "pip", "pip3",
                "make", "cmake", "ninja", "pytest", "tox", "cargo", "go", "dotnet", "gradle",
                "mvn", "bundle", "bash", "sh", "pwsh"}
    at_command = True
    try:
        for token in lexer:
            if token and all(c in ";&|()\n" for c in token):
                at_command = True
            elif at_command:
                if re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", token):
                    continue
                if token in {"sudo", "env", "then", "do", "exec"}:
                    continue
                if token.startswith("./") or token in commands:
                    return True
                at_command = False
    except ValueError:
        return False
    return False


class Analysis:
    def __init__(self, documents, errors=(), actions=None):
        self.docs = documents
        self.actions = actions or ActionCatalog({})
        self.result = {"tool": "workflow-trust-auditor", "version": __version__, "schema_version": 1,
                       "findings": [], "jobs": [], "calls": [], "errors": list(errors),
                       "notes": [], "files_analyzed": sorted(documents), "baseline_used": False, "resolved": []}
        self.visits = 0
        self.called = set()

    def error(self, path, message):
        item = {"path": path, "message": message}
        if item not in self.result["errors"]:
            self.result["errors"].append(item)

    def add(self, rule, doc, key, job, sink, context, trace, capabilities, extra=""):
        if len(self.result["findings"]) >= MAX_FINDINGS:
            raise InputError("finding limit exceeded")
        title, severity, remediation, reference = RULES[rule]
        # Exclude line numbers so inserting comments does not reset a baseline.
        identity = [rule, doc.path, job, sink, context, [t["message"] for t in trace]]
        fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        finding = {"rule_id": rule, "title": title, "severity": severity, "location": doc.location(key),
                   "job": job, "context": context, "message": title + (". " + extra if extra else ""),
                   "trace": trace, "capabilities": capabilities, "remediation": remediation,
                   "reference": reference, "fingerprint": fingerprint, "baseline_state": "new"}
        if not any(f["fingerprint"] == fingerprint for f in self.result["findings"]):
            self.result["findings"].append(finding)

    def visit(self, path, events, inputs, cap, context, call_trace, stack=()):
        if path in stack or len(stack) >= 8:
            self.error(path, "local reusable-workflow cycle or call depth limit")
            return
        self.visits += 1
        if self.visits > MAX_CONTEXTS:
            raise InputError("workflow context limit exceeded")
        doc = self.docs[path]
        workflow_permissions = restrict_permissions(permission_map(doc.data.get("permissions"), cap), cap)
        self.check_env(doc.data.get("env", {}), inputs, doc, ("env",))
        workflow_env = environment_bindings(doc.data.get("env", {}), inputs, doc, ("env",))
        for job_id, job in doc.data["jobs"].items():
            key = ("jobs", job_id)
            if is_false(job.get("if")):
                continue
            permissions = restrict_permissions(permission_map(job.get("permissions"), workflow_permissions), cap)
            capabilities = {
                "declared_permissions": permissions if permissions is not None else "repository defaults unknown",
                "write_scopes": sorted(k for k, v in (permissions or {}).items() if v == "write"),
                "secret_references_present": any(re.search(r"\$\{\{[^}]*\bsecrets(?:\.|\[)", x) for x in strings(job)),
                "privileged_event_context": bool(events & PRIVILEGED),
                "conditions_present": "if" in job,
                "runtime_policy_verified": False,
            }
            job_context = context + [path + "::" + job_id]
            self.result["jobs"].append({"path": path, "job": job_id, "events": sorted(events),
                                        "context": job_context, **capabilities})
            base_trace = call_trace + [{**doc.location(key), "message": "job reached by: " + ", ".join(sorted(events))}]
            self.check_env(job.get("env", {}), workflow_env, doc, key + ("env",))
            bindings = environment_bindings(job.get("env", {}), workflow_env, doc, key + ("env",))
            if permissions and permissions.get("*") == "write":
                self.add("WTA003", doc, key + ("permissions",), job_id, "permissions", job_context, base_trace, capabilities)
            runs_on = job.get("runs-on", [])
            labels = runs_on.get("labels", []) if isinstance(runs_on, dict) else runs_on
            if isinstance(labels, str):
                labels = [labels]
            if isinstance(labels, list) and "self-hosted" in labels and events & EXTERNAL:
                self.add("WTA005", doc, key + ("runs-on",), job_id, "runner", job_context, base_trace, capabilities)
            if "uses" in job:
                self.reusable(doc, job_id, job, key, events, bindings, permissions, job_context, base_trace, stack)
                continue
            self.visit_steps(doc, job["steps"], key + ("steps",), events, bindings,
                             job_id, job_context, call_trace, base_trace, capabilities,
                             {"checkout": None, "artifact": None}, stack + (doc.path,))

    def check_env(self, env, bindings, doc, key):
        if not isinstance(env, dict):
            raise InputError("environment declarations must be mappings")
        for name, value in env.items():
            self.check_references(value, bindings, doc, key + (name,))

    def check_references(self, value, bindings, doc, key):
        for ref in references(value):
            if ref.startswith(("needs.", "steps.")) or (ref.startswith(("env.", "inputs.")) and ref not in bindings):
                self.error(doc.path, "unresolved expression provenance at line " + str(doc.location(key)["line"]))

    def visit_steps(self, doc, steps, steps_key, events, bindings, job_id, context,
                    call_trace, base_trace, capabilities, state, stack):
        for index, step in enumerate(steps):
            step_key = steps_key + (index,)
            if is_false(step.get("if")):
                continue
            self.check_env(step.get("env", {}), bindings, doc, step_key + ("env",))
            step_bindings = environment_bindings(step.get("env", {}), bindings, doc, step_key + ("env",))
            step_capabilities = {**capabilities, "conditions_present": capabilities["conditions_present"] or "if" in step}
            uses = step.get("uses", "")
            if not isinstance(uses, str):
                raise InputError("step uses must be a string")
            step_identity = str(step.get("id", index))
            step_trace = {**doc.location(step_key), "message": "step " + step_identity}
            if uses.startswith("$/"):
                self.error(doc.path, "self-repository action references are outside the local checkout model")
            elif uses and mutable_reference(uses):
                self.add("WTA004", doc, step_key + ("uses",), job_id, step_identity, context, base_trace + [step_trace], step_capabilities)
            if uses.lower().startswith("actions/checkout@"):
                with_ = step.get("with", {})
                if not isinstance(with_, dict):
                    raise InputError("checkout inputs must be a mapping")
                refs = references(str(with_.get("ref", "")) + " " + str(with_.get("repository", "")))
                untrusted = any(r.startswith("github.event.pull_request.head.") or r == "github.head_ref" or
                                r.startswith("github.event.workflow_run.head_") for r in refs)
                # A subsequent checkout does not prove every prior checkout path was cleared.
                if untrusted:
                    state["checkout"] = base_trace + [{**doc.location(step_key + ("with",)), "message": "checkout references an event-controlled revision"}]
            if uses.lower().startswith("actions/download-artifact@"):
                state["artifact"] = base_trace + [{**doc.location(step_key), "message": "artifact download precedes command execution"}]
            run = step.get("run")
            github_script = uses.lower().startswith("actions/github-script@")
            script = step.get("with", {}).get("script") if github_script and isinstance(step.get("with"), dict) else None
            sink_key = step_key + (("run",) if run is not None else ("with", "script"))
            code = run if run is not None else script
            if code is not None and not isinstance(code, str):
                raise InputError("script must be a string")
            if code:
                for ref in references(code):
                    if ref.startswith(("needs.", "steps.")) or (ref.startswith(("env.", "inputs.")) and ref not in step_bindings):
                        self.error(doc.path, "unresolved expression provenance at script line " + str(doc.location(sink_key)["line"]))
                for source in sources(code, step_bindings, doc, sink_key):
                    self.add("WTA001", doc, sink_key, job_id, step_identity, context,
                             call_trace + source["trace"] + [{**doc.location(sink_key), "message": "data interpolated into executable script"}],
                             step_capabilities)
            executes_checkout = may_execute_workspace(run) or uses.startswith("./")
            if state["checkout"] and executes_checkout and events & PRIVILEGED:
                self.add("WTA002", doc, step_key, job_id, step_identity, context, state["checkout"] + [step_trace], step_capabilities,
                         "Execution is a candidate; shell semantics and path use are not resolved.")
            if state["artifact"] and may_execute_workspace(run) and "workflow_run" in events:
                self.add("WTA006", doc, step_key, job_id, step_identity, context, state["artifact"] + [step_trace], step_capabilities,
                         "Ordering is observed; execution of artifact contents is not proven.")

            if uses.startswith("./"):
                self.composite(doc, step, step_key, events, step_bindings, job_id, context,
                               call_trace, base_trace, capabilities, state, stack, step_identity)

    def composite(self, doc, step, key, events, bindings, job_id, context,
                  call_trace, base_trace, capabilities, state, stack, step_identity):
        try:
            directory = action_directory(step["uses"])
            child = self.actions.get(directory)
            if child.path not in self.result["files_analyzed"]:
                self.result["files_analyzed"].append(child.path)
            if child.data["runs"]["using"] != "composite":
                raise InputError("local JavaScript/Docker action bodies are outside the composite model")
            if child.path in stack or len(stack) >= 8:
                raise InputError("local action cycle or combined call depth limit")
            self.visits += 1
            if self.visits > MAX_CONTEXTS:
                raise InputError("workflow/action context limit exceeded")
            values = step.get("with", {})
            if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
                raise InputError("local action inputs must be a mapping of strings")
            # A composite receives its own inputs and the caller step's env.
            # Parent reusable/composite inputs must not leak across this boundary.
            passed = {k: v for k, v in bindings.items() if k.startswith("env.")}
            for name, spec in child.data.get("inputs", {}).items():
                if name not in values:
                    default = spec.get("default", "")
                    if "${{" in default:
                        self.error(child.path, "expression-valued action defaults require manual review at line " +
                                   str(child.location(("inputs", name, "default"))["line"]))
                    passed["inputs." + name] = []
            hop = {**doc.location(key + ("uses",)), "message": "local composite-action call: " + step_identity}
            for name, value in values.items():
                self.check_references(value, bindings, doc, key + ("with", name))
                passed["inputs." + name] = sources(value, bindings, doc, key + ("with", name))
            child_context = context + [doc.path + "::action-step:" + step_identity + "->" + child.path]
            self.result["calls"].append({"kind": "composite_action", "caller": doc.path, "job": job_id,
                                         "step": step_identity, "callee": child.path,
                                         "location": doc.location(key + ("uses",)), "context": child_context})
            inherited = {**capabilities, "conditions_present": capabilities["conditions_present"] or "if" in step,
                         "secret_references_present": capabilities["secret_references_present"] or
                         any(re.search(r"\$\{\{[^}]*\bsecrets(?:\.|\[)", x) for x in strings(child.data))}
            self.visit_steps(child, child.data["runs"]["steps"], ("runs", "steps"), events, passed,
                             job_id, child_context, call_trace + [hop], base_trace + [hop],
                             inherited, state, stack + (child.path,))
        except (InputError, OSError, ValueError) as exc:
            message = str(exc) if isinstance(exc, ValueError) else "local action metadata cannot be read"
            self.error(doc.path, message + " (action call line " + str(doc.location(key)["line"]) + ")")

    def reusable(self, doc, job_id, job, key, events, bindings, permissions, context, trace, stack):
        uses = job["uses"]
        if not uses.startswith("./"):
            if mutable_reference(uses):
                self.add("WTA004", doc, key + ("uses",), job_id, "call", context, trace, {"runtime_policy_verified": False})
                if job.get("secrets") == "inherit":
                    self.add("WTA007", doc, key + ("secrets",), job_id, "call-secrets", context, trace, {"runtime_policy_verified": False})
            note = "Remote reusable-workflow bodies are not fetched or analyzed."
            if note not in self.result["notes"]:
                self.result["notes"].append(note)
            return
        target = PurePosixPath(uses[2:])
        if ".." in target.parts or target.as_posix() not in self.docs:
            self.error(doc.path, "local reusable workflow is missing, outside scope, or uses path traversal")
            return
        child = self.docs[target.as_posix()]
        if "workflow_call" not in trigger_names(child):
            self.error(child.path, "local reusable target does not declare workflow_call")
            return
        values = job.get("with", {})
        if not isinstance(values, dict):
            raise InputError("reusable workflow inputs must be a mapping")
        for value in values.values():
            for ref in references(value):
                if ref.startswith(("needs.", "steps.")) or (ref.startswith(("env.", "inputs.")) and ref not in bindings):
                    self.error(doc.path, "unresolved expression provenance at local workflow call")
        passed = {"inputs." + k: sources(v, bindings, doc, key + ("with", k)) for k, v in values.items()}
        self.called.add(child.path)
        self.result["calls"].append({"caller": doc.path, "job": job_id, "callee": child.path,
                                     "location": doc.location(key + ("uses",)), "context": context})
        self.visit(child.path, events, passed, permissions, context,
                   trace + [{**doc.location(key + ("uses",)), "message": "local reusable-workflow call"}], stack + (doc.path,))

    def run(self):
        for path, doc in sorted(self.docs.items()):
            events = trigger_names(doc) - {"workflow_call"}
            if not events:
                continue
            try:
                self.visit(path, events, {}, None, [], [])
            except (InputError, ValueError) as exc:
                self.error(path, str(exc))
        for path, doc in self.docs.items():
            if trigger_names(doc) == {"workflow_call"} and path not in self.called:
                self.error(path, "reusable workflow has no analyzed local caller; input context is unresolved")
        self.result["files_analyzed"].sort()
        self.result["findings"].sort(key=lambda f: (f["location"]["path"], f["location"]["line"], f["rule_id"], f["fingerprint"]))
        self.result["incomplete"] = bool(self.result["errors"])
        return self.result


def analyze_sources(files, *, action_root=None):
    docs, errors = {}, []
    if len(files) > 100 or sum(len(v.encode("utf-8")) for v in files.values()) > 4 * 1024 * 1024:
        return Analysis({}, [{"path": ".github/workflows", "message": "input collection exceeds 100 files or 4 MiB"}]).run()
    for path, text in sorted(files.items()):
        if PurePosixPath(path).name in {"action.yml", "action.yaml"}:
            continue
        try:
            docs[path] = parse(text, path)
        except InputError as exc:
            errors.append({"path": path, "message": str(exc)})
    if not docs and not errors:
        errors.append({"path": ".github/workflows", "message": "no workflow files found"})
    return Analysis(docs, errors, ActionCatalog(files, action_root)).run()


def scan_repository(root):
    root = Path(root)
    directory = root / ".github" / "workflows"
    files, errors = {}, []
    try:
        if root.is_symlink() or (root / ".github").is_symlink() or directory.is_symlink():
            raise InputError("symlinked repository or workflow directory rejected")
        if not directory.is_dir():
            raise InputError("expected a repository containing .github/workflows")
        size = 0
        for path in sorted(directory.iterdir()):
            if path.suffix.lower() not in {".yml", ".yaml"}:
                continue
            rel = path.relative_to(root).as_posix()
            if len(files) + len(errors) >= 100:
                raise InputError("workflow file limit exceeded")
            try:
                text = read_file(path)
                size += len(text.encode("utf-8"))
                if size > 4 * 1024 * 1024:
                    raise InputError("total input exceeds 4 MiB")
                files[rel] = text
            except (OSError, InputError):
                errors.append({"path": rel, "message": "workflow cannot be read as bounded regular UTF-8 input"})
    except (OSError, InputError) as exc:
        errors.append({"path": ".github/workflows", "message": str(exc) if isinstance(exc, InputError) else "workflow directory cannot be read"})
    result = analyze_sources(files, action_root=root)
    result["errors"].extend(errors)
    result["incomplete"] = bool(result["errors"])
    return result
