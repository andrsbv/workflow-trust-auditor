"""Deterministic reports. Raw workflow scripts and secret values are not included."""
from collections import Counter
import base64
import hashlib
import html
import json
import re
from urllib.parse import quote

from .analyzer import MAX_FINDINGS, RULES


def visible(value):
    return "".join(f"\\u{ord(c):04x}" if ord(c) < 32 or 0x7f <= ord(c) < 0xa0 or c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" else c for c in str(value))


def apply_baseline(result, baseline):
    if (
        not isinstance(baseline, dict)
        or baseline.get("tool") != "workflow-trust-auditor"
        or type(baseline.get("schema_version")) is not int
        or baseline["schema_version"] != 1
    ):
        raise ValueError("baseline must be a Workflow Trust Auditor JSON report with schema_version 1")
    if baseline.get("incomplete") is not False:
        raise ValueError("an incomplete report cannot be used as a baseline")
    findings = baseline.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("invalid baseline findings")
    prior = set()
    for f in findings:
        fingerprint = f.get("fingerprint") if isinstance(f, dict) else None
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ValueError("invalid baseline fingerprint")
        prior.add(fingerprint)
    current = {f["fingerprint"] for f in result["findings"]}
    for f in result["findings"]:
        f["baseline_state"] = "unchanged" if f["fingerprint"] in prior else "new"
    result["baseline_used"] = True
    # An incomplete scan cannot establish resolution of absent findings.
    result["resolved"] = sorted(prior - current) if not result["incomplete"] else []
    return result


def text_report(result):
    lines = ["Workflow Trust Auditor | static review candidates", f"{len(result['files_analyzed'])} files | {len(result['jobs'])} job contexts | {len(result['findings'])} findings",
             "Coverage: " + ("INCOMPLETE" if result["incomplete"] else "completed within documented scope")]
    if result["baseline_used"]:
        lines.append("Baseline: " + str(len(result["resolved"])) + " resolved prior fingerprints within current coverage.")
    for f in result["findings"]:
        loc = f["location"]
        lines.append(f"\n{f['severity'].upper()} {f['rule_id']} [{f['baseline_state']}] {visible(loc['path'])}:{loc['line']} {f['title']}")
        for t in f["trace"]:
            lines.append(f"  {visible(t['path'])}:{t['line']} — {visible(t['message'])}")
        lines.append("  Review: " + f["remediation"])
    for e in result["errors"]:
        lines.append("ERROR " + visible(e["path"]) + ": " + visible(e["message"]))
    lines.append("\nRuntime permissions, conditions and exploitability are not verified.")
    return "\n".join(lines) + "\n"


def sarif_report(result):
    def location(loc, message=None):
        value = {"physicalLocation": {"artifactLocation": {"uri": quote(loc["path"], safe="/")},
                                      "region": {"startLine": loc["line"]}}}
        if message:
            value["message"] = {"text": visible(message)}
        return value
    rules = [{"id": k, "shortDescription": {"text": v[0]}, "helpUri": v[3], "help": {"text": v[2]}} for k, v in RULES.items()]
    findings = []
    for f in result["findings"]:
        item = {"ruleId": f["rule_id"], "level": "error" if f["severity"] == "high" else "warning",
                "message": {"text": f["message"]}, "locations": [location(f["location"])],
                "partialFingerprints": {"wta/v1": f["fingerprint"]},
                "codeFlows": [{"threadFlows": [{"locations": [{"location": location(t, t["message"])} for t in f["trace"]]}]}],
                "properties": {"reviewCandidate": True, "context": f["context"], "capabilities": f["capabilities"]}}
        if result["baseline_used"]:
            item["baselineState"] = f["baseline_state"]
        findings.append(item)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Workflow Trust Auditor", "version": result["version"],
                                          "informationUri": "https://github.com/andrsbv/workflow-trust-auditor", "rules": rules}},
                      "results": findings,
                      "invocations": [{"executionSuccessful": not result["incomplete"],
                                       "toolExecutionNotifications": [{"level": "error", "message": {"text": visible(e['path']) + ': ' + visible(e['message'])}} for e in result["errors"]]}]}]}


def html_report(result):
    """Render evidence without scripts from the scanned repository or persistent storage."""
    from .report_view import SCRIPT, STYLE

    def esc(value):
        return html.escape(visible(value), quote=True)

    counts = Counter(f["severity"] for f in result["findings"])
    canonical = json.dumps(result, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    report_id = hashlib.sha256(canonical.encode()).hexdigest()
    digest = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    baseline = ""
    if result["baseline_used"]:
        baseline = f'<p>Baseline comparison · {len(result["resolved"])} resolved prior fingerprints within current coverage.</p>'
    findings = []
    for index, f in enumerate(result["findings"], 1):
        trace = "".join(
            f"<li><span>{esc(t['message'])}</span><code>{esc(t['path'])}:{t['line']}</code></li>"
            for t in f["trace"]
        )
        capabilities = html.escape(json.dumps(f["capabilities"], ensure_ascii=True, indent=2), quote=True)
        message = f"<p>{esc(f['message'])}</p>" if f["message"] != f["title"] else ""
        findings.append(f"""<article tabindex="-1" data-path="{esc(f['location']['path'])}" data-severity="{esc(f['severity'])}" data-state="{esc(f['baseline_state'])}">
<div class="row"><div><span class="type {esc(f['severity'])}">{esc(f['rule_id'])} · {esc(f['severity'].upper())}</span>
<span class="small"> / {esc(f['baseline_state'])}</span></div>
<label class="check"><input type="checkbox" autocomplete="off" aria-label="Reviewed finding {index}"> Reviewed</label></div>
<h3>{esc(f['title'])}</h3>
<p class="small">{esc(f['location']['path'])}:{f['location']['line']} · Job {esc(f['job'])}</p>
<ol class="trace">{trace}</ol>
{message}
<div class="fix"><strong>Suggested change</strong><p>{esc(f['remediation'])}</p></div>
<details><summary>Declared capabilities and call context</summary><pre>{capabilities}</pre>
<p>{esc(' → '.join(f['context']))}</p></details>
<a href="{esc(f['reference'])}">Primary reference</a>
</article>""")
    errors = "".join(f"<li>{esc(e['path'])}: {esc(e['message'])}</li>" for e in result["errors"])
    coverage = ('<strong class="warning">INCOMPLETE ANALYSIS</strong>' if result["incomplete"]
                else '<strong>Completed within documented scope</strong>')
    no_findings = ("No findings match these filters." if findings
                   else "No candidates in the analyzed paths. Review the coverage above.")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>Workflow Trust Auditor · Review</title>
<style>{STYLE}</style></head>
<body>
<header><strong>Workflow Trust Auditor</strong><a href="https://github.com/andrsbv/workflow-trust-auditor">Source &amp; scope</a></header>
<main><h1>GitHub Actions review</h1>
<div class="metrics">
<span><b>{counts['high']}</b> high priority</span>
<span><b>{counts['medium']}</b> medium priority</span>
<span><b>{len(result['jobs'])}</b> job contexts</span>
<span><b>{len(result['calls'])}</b> local calls</span>
</div>
<div class="scope">{coverage} · These are static review candidates.
Runtime conditions, token policies, approvals and cloud trust policies require a separate review.
{baseline}{'<ul>'+errors+'</ul>' if errors else ''}</div>
<section id="review" data-report="{report_id}" {'hidden' if not findings else ''}>
<div class="row"><h2>Review queue</h2>
<div class="tools"><button id="resume">Load checklist</button>
<input id="file" type="file" accept=".json,application/json" aria-label="Review checklist" hidden>
<button id="save" class="primary">Save checklist</button></div></div>
<p class="small" id="instructions">Marks stay in this tab until you save. Loading a checklist adds marks to this report. Your baseline and CI results stay unchanged.</p>
<p id="status" role="status"></p>
<div class="filters"><label>Search rule, job or path<input id="search" type="search" placeholder="WTA001 or publish.yml"></label>
<label>Priority<select id="severity"><option value="">All priorities</option><option value="high">High</option><option value="medium">Medium</option></select></label>
<label>Baseline<select id="state"><option value="">All states</option><option value="new">New</option><option value="unchanged">Unchanged</option></select></label>
<label class="check"><input id="pending" type="checkbox">Pending only</label><button id="reset">Reset filters</button></div>
<section class="by-file" aria-label="Review by file">
<div class="row"><h3>Review by file</h3><button id="allFiles" aria-pressed="true">All files</button></div>
<div id="files" role="group" aria-label="Limit to one file"></div>
</section>
<div class="progress"><div><span id="count" tabindex="-1" role="status"></span>
<progress id="completion" max="{max(1, len(findings))}" value="0" aria-label="Reviewed across all files"></progress></div>
<div class="tools"><button id="undo" disabled>Undo mark</button>
<button id="nextPending">Next pending</button></div></div>
</section>
<p id="empty" {'hidden' if findings else ''}>{no_findings} Absence of findings cannot establish safety.</p>
{''.join(findings)}
<footer>Workflow Trust Auditor {esc(result['version'])} · by andrsbv · No remote assets or telemetry.<br>
Reports include file paths, job IDs, declared scopes and field names. Review before sharing.</footer>
</main><script>{SCRIPT}</script></body></html>"""
