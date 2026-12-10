"""Deterministic reports. Raw workflow scripts and secret values are not included."""
from collections import Counter
import hashlib
import html
import json
import re
from urllib.parse import quote

from .analyzer import RULES


def visible(value):
    return "".join(f"\\u{ord(c):04x}" if ord(c) < 32 or 0x7f <= ord(c) < 0xa0 or c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" else c for c in str(value))


def apply_baseline(result, baseline):
    if not isinstance(baseline, dict) or baseline.get("tool") != "workflow-trust-auditor" or baseline.get("schema_version") != 1:
        raise ValueError("baseline must be a Workflow Trust Auditor JSON report with schema_version 1")
    if baseline.get("incomplete") is not False:
        raise ValueError("an incomplete report cannot be used as a baseline")
    findings = baseline.get("findings")
    if not isinstance(findings, list) or len(findings) > 2000:
        raise ValueError("invalid baseline findings")
    prior = set()
    for f in findings:
        if not isinstance(f, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(f.get("fingerprint", ""))):
            raise ValueError("invalid baseline fingerprint")
        prior.add(f["fingerprint"])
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
    esc = lambda x: html.escape(visible(x), quote=True)
    counts = Counter(f["severity"] for f in result["findings"])
    baseline = (f'<p class="small">Baseline comparison: {len(result["resolved"])} resolved prior fingerprints within current coverage.</p>'
                if result["baseline_used"] else "")
    findings = []
    for f in result["findings"]:
        trace = "".join(f"<li><strong>{esc(t['message'])}</strong><code>{esc(t['path'])}:{t['line']}</code></li>" for t in f["trace"])
        # JSON escapes data controls; preserve only the formatter's own line breaks.
        capabilities = html.escape(json.dumps(f["capabilities"], ensure_ascii=True, indent=2), quote=True)
        findings.append(f"""<article data-severity="{f['severity']}" data-state="{f['baseline_state']}"><div class="row"><span class="pill {f['severity']}">{f['severity'].upper()} · {f['rule_id']}</span><span class="small">{f['baseline_state']}</span></div><h3>{esc(f['title'])}</h3><p class="small">{esc(f['location']['path'])}:{f['location']['line']} · Job {esc(f['job'])}</p><ol class="trace">{trace}</ol><p>{esc(f['message'])}</p><div class="fix"><strong>Review and remediate</strong><p>{esc(f['remediation'])}</p></div><details><summary>Declared capabilities and call context</summary><pre>{capabilities}</pre><p>{esc(' → '.join(f['context']))}</p></details><p><a href="{esc(f['reference'])}">Primary reference</a></p></article>""")
    errors = "".join(f"<li>{esc(e['path'])}: {esc(e['message'])}</li>" for e in result["errors"])
    script = """const q=document.querySelector('#search'),s=document.querySelector('#severity'),b=document.querySelector('#state'),cards=[...document.querySelectorAll('article')];function filter(){let n=0;for(const c of cards){const show=c.textContent.toLowerCase().includes(q.value.toLowerCase())&&(!s.value||c.dataset.severity===s.value)&&(!b.value||c.dataset.state===b.value);c.hidden=!show;n+=show?1:0}document.querySelector('#count').textContent=n+' of '+cards.length+' findings';document.querySelector('#empty').hidden=n!==0}for(const x of [q,s,b])x.addEventListener('input',filter);filter();"""
    import base64
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"><title>Workflow Trust Auditor · Evidence report</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f4f5ef;color:#18302b;font:16px/1.6 system-ui,sans-serif}}main,header{{max-width:1080px;margin:auto;padding:32px 24px}}header{{display:flex;justify-content:space-between;border-bottom:1px solid #d5ded5;font-weight:700}}a{{color:#0b5b48;text-underline-offset:4px}}h1{{font-size:clamp(36px,5vw,60px);line-height:1.05;letter-spacing:-.04em;max-width:800px;margin:25px 0}}h2{{font-size:26px}}h3{{font-size:21px;line-height:1.35}}.intro{{color:#52635c;max-width:760px}}.eyebrow,.small{{font-size:12px;color:#52635c}}.eyebrow{{text-transform:uppercase;letter-spacing:.15em;font-weight:700}}.metrics{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:32px 0}}.metric,article{{background:white;border:1px solid #d5ded5;border-radius:9px;padding:24px}}.metric strong{{display:block;font-size:32px}}.notice{{padding:16px 20px;border-left:4px solid #0b5b48;background:#e7efdc;margin:24px 0}}.filters,.row{{display:flex;gap:16px;justify-content:space-between;flex-wrap:wrap}}label{{font-size:12px;display:block}}input,select{{font:inherit;display:block;background:white;color:#18302b;border:1px solid #b8c7bd;border-radius:5px;padding:10px;margin-top:5px}}input{{min-width:260px}}:focus-visible{{outline:3px solid #0b5b48;outline-offset:4px}}article{{margin:20px 0;overflow-wrap:anywhere}}.pill{{padding:4px 9px;border-radius:4px;background:#fff0cf;font-size:11px;font-weight:750}}.high{{background:#f8e1db;color:#7d2517}}.trace{{list-style:none;padding:0;counter-reset:step}}.trace li{{position:relative;border-left:2px solid #bdcec2;padding:0 0 18px 22px;margin-left:13px;counter-increment:step}}.trace li:before{{content:counter(step);position:absolute;left:-13px;background:#18302b;color:white;width:24px;height:24px;border-radius:50%;text-align:center;font:12px/24px ui-monospace,monospace}}code{{display:block;font:12px/1.7 ui-monospace,monospace;color:#52635c}}.fix{{background:#f0f4ea;padding:16px;border-radius:5px}}.fix p{{margin:5px 0}}details{{margin-top:18px}}summary{{cursor:pointer}}pre{{white-space:pre-wrap;font:12px/1.6 ui-monospace,monospace}}[hidden]{{display:none!important}}footer{{font-size:12px;color:#52635c;margin:36px 0}}@media(max-width:650px){{.metrics{{grid-template-columns:1fr 1fr}}.filters{{display:block}}label{{margin-bottom:12px}}input,select{{width:100%;min-width:0}}header{{font-size:13px}}}}@media print{{.filters{{display:none}}body{{background:white}}article{{break-inside:avoid}}}}
</style></head><body><header><span>Workflow Trust Auditor</span><a href="https://github.com/andrsbv/workflow-trust-auditor">Source & scope</a></header><main><div class="eyebrow">CI/CD · Static trust-boundary review</div><h1>Follow the data.<br>Review the trust boundary.</h1><p class="intro">Evidence paths through GitHub Actions workflows: event input, local reusable workflows, composite actions, script sinks and declared capabilities. No workflow code is executed.</p><div class="metrics"><div class="metric">High priority<strong>{counts['high']}</strong></div><div class="metric">Medium priority<strong>{counts['medium']}</strong></div><div class="metric">Job contexts<strong>{len(result['jobs'])}</strong></div><div class="metric">Local calls<strong>{len(result['calls'])}</strong></div></div><div class="notice"><strong>{'INCOMPLETE ANALYSIS' if result['incomplete'] else 'Completed within documented scope'}</strong><br>Review candidates, not confirmed exploits. Conditions, runtime token policies, environment approvals and cloud trust policies are not evaluated.</div>{baseline}{'<ul>'+errors+'</ul>' if errors else ''}<h2>Findings and evidence paths</h2><div class="filters"><div><label for="search">Search rule, job or path</label><input id="search" type="search" placeholder="Try WTA001 or publish.yml"></div><div><label for="severity">Priority</label><select id="severity"><option value="">All priorities</option><option value="high">High</option><option value="medium">Medium</option></select></div><div><label for="state">Baseline state</label><select id="state"><option value="">All findings</option><option value="new">New</option><option value="unchanged">Unchanged</option></select></div></div><p id="count" class="small" role="status"></p><p id="empty" hidden>No findings match these filters. Absence of findings is not proof of safety.</p>{''.join(findings)}<footer>Workflow Trust Auditor {result['version']} · by andrsbv · No remote assets or telemetry.<br>Reports include file paths, job IDs, declared scopes and field names. Review before sharing.</footer></main><script>{script}</script></body></html>"""
