"""Regenerate the public casebook from the same fixtures exercised by the CLI.

No workflow/action code runs. --check verifies checked-in reports are current.
"""
import argparse
import base64
import hashlib
import html
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from wta import __version__
from wta.analyzer import scan_repository
from wta.report import apply_baseline, html_report

SCRIPT = """const buttons=[...document.querySelectorAll('button[data-mode]')];
for(const button of buttons)button.addEventListener('click',()=>{
for(const item of buttons)item.setAttribute('aria-pressed',String(item===button));
for(const panel of document.querySelectorAll('[data-panel]'))panel.hidden=panel.dataset.panel!==button.dataset.mode;
document.getElementById('status').textContent=button.dataset.mode==='risky'?'Before: 1 high-priority review candidate.':'After: 0 candidates in this fixture; 1 prior fingerprint resolved.';
});"""


def render(before, after):
    esc=html.escape
    digest=base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    paths=['.github/workflows/entry.yml','.github/workflows/review.yml','.github/actions/relay/action.yml','.github/actions/render/action.yml']
    descriptions=['Event field enters the reusable-workflow input.','The job forwards its input to a local action.','The composite explicitly forwards its own input.','The final step chooses how to pass data to the shell.']
    evidence=before['findings'][0]['trace']
    messages=["untrusted event field:","expression reference: inputs.","expression reference: inputs.","data interpolated into executable script"]
    stages=''.join(f'<li><span class="number">{i+1:02d}</span><div><strong>{esc(descriptions[i])}</strong><code>{esc(path)}:{next(t["line"] for t in evidence if t["path"]==path and t["message"].startswith(messages[i]))}</code></div></li>' for i,path in enumerate(paths))
    panels=[]
    for mode,title,description in [
        ('risky','The value becomes part of the script.','A GitHub expression substitutes the input into shell source before execution. Quoting that expression does not preserve the data boundary.'),
        ('hardened','The shell receives a data value.','The title is assigned through env and read as a quoted shell variable. This fixture does not evaluate that value as shell code.')]:
        code=(ROOT/'examples/composite'/mode/paths[-1]).read_text()
        count=len((before if mode=='risky' else after)['findings'])
        panels.append(f'''<section data-panel="{mode}" {'hidden' if mode=='hardened' else ''} aria-label="{mode} fixture"><div class="panel-head"><div><span class="eyebrow">{'Before' if mode=='risky' else 'After'} / final action</span><h2>{title}</h2><p>{description}</p></div><div class="result"><strong>{count}</strong><span>review candidate{'s' if count!=1 else ''}</span></div></div><pre><code>{esc(code)}</code></pre><div class="links"><a class="button" href="composite-{mode}.html">Inspect the generated report →</a><a href="composite-{mode}.json">JSON evidence</a><a href="https://github.com/andrsbv/workflow-trust-auditor/tree/main/examples/composite/{mode}">Fixture source</a></div></section>''')
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"><title>Workflow Trust Auditor · Composite action casebook</title><style>
:root{{--ink:#19352e;--muted:#53655c;--paper:#f4f5ed;--line:#d3ddd1;--accent:#d9ee97}}*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font:16px/1.65 system-ui,sans-serif}}main{{max-width:1110px;margin:auto;padding:36px 28px}}header{{display:flex;justify-content:space-between;gap:20px;flex-wrap:wrap;padding-bottom:24px;border-bottom:1px solid var(--line)}}a{{color:#0b5b48;text-underline-offset:4px}}.eyebrow{{font:700 11px/1.5 ui-monospace,monospace;letter-spacing:.13em;text-transform:uppercase}}h1{{font-size:clamp(36px,5vw,63px);line-height:1.07;letter-spacing:-.04em;margin:38px 0 20px}}.intro{{max-width:830px;color:var(--muted);font-size:18px}}.facts{{display:flex;gap:12px;flex-wrap:wrap;margin:27px 0}}.facts span{{padding:8px 13px;border:1px solid var(--line);border-radius:4px;font:12px ui-monospace,monospace}}.route{{display:grid;grid-template-columns:1fr 1.7fr;gap:40px;border-top:1px solid var(--line);padding:30px 0}}h2{{font-size:25px;line-height:1.25;letter-spacing:-.02em}}.route p,section p{{color:var(--muted)}}ol{{list-style:none;padding:0;margin:0}}li{{display:flex;gap:16px;margin:0;padding:0 0 22px}}.number{{font:12px/36px ui-monospace,monospace;background:#e2e9da;border-radius:50%;width:36px;height:36px;flex-shrink:0;text-align:center}}li strong{{font-size:14px}}li code{{display:block;font-size:11px;overflow-wrap:anywhere;color:var(--muted)}}.switch{{display:flex;gap:8px;margin:16px 0;flex-wrap:wrap}}button,.button{{font:650 14px/1.5 system-ui,sans-serif;padding:12px 18px;border:1px solid #aebfac;border-radius:6px;cursor:pointer;text-decoration:none}}button{{background:white;color:var(--ink)}}button[aria-pressed="true"],.button{{background:var(--ink);color:white;border-color:var(--ink)}}:focus-visible{{outline:3px solid #906213;outline-offset:4px}}#status{{font-size:13px;color:var(--muted)}}section{{background:white;border:1px solid var(--line);border-radius:12px;padding:28px}}.panel-head{{display:flex;gap:28px;justify-content:space-between;align-items:start}}.panel-head p{{max-width:680px}}.result{{min-width:145px;padding:16px;background:#edf2e4;border-radius:6px;text-align:center}}.result strong{{font-size:36px;display:block}}.result span{{font-size:12px}}pre{{background:#18342d;color:#eef2e7;padding:24px;border-radius:7px;overflow-x:auto;font:13px/1.7 ui-monospace,monospace}}.links{{display:flex;gap:18px;align-items:center;flex-wrap:wrap;margin-top:22px}}.boundary{{border-left:3px solid #718e4b;padding:10px 22px;margin:30px 0;color:var(--muted)}}footer{{font-size:12px;color:var(--muted);padding:20px 0;border-top:1px solid var(--line)}}[hidden]{{display:none!important}}@media(max-width:720px){{main{{padding:25px 18px}}.route{{grid-template-columns:1fr;gap:15px}}.panel-head{{display:block}}.result{{display:inline-block;min-width:130px}}section{{padding:20px}}pre{{font-size:12px;padding:16px}}}}@media print{{.switch{{display:none}}[data-panel][hidden]{{display:block!important;margin-top:24px}}pre{{white-space:pre-wrap}}}}
</style></head><body><main><header><span class="eyebrow">Workflow Trust Auditor {__version__} / Case 01</span><a href="https://github.com/andrsbv/workflow-trust-auditor">Source &amp; quick start ↗</a></header><h1>One input. Four files.<br>One reviewable boundary.</h1><p class="intro">Follow a pull-request title through a reusable workflow and two local composite actions. Compare the generated evidence before and after changing how the final shell step receives data.</p><div class="facts"><span>{len(before['files_analyzed'])} analyzed files</span><span>{len(before['calls'])} local call edges</span><span>1 targeted change</span><span>Offline, synthetic fixtures</span></div><div class="route"><div><span class="eyebrow">The route</span><h2>Keep the source visible<br>across every call.</h2><p>The same action can receive a different value from each caller. Input bindings stay local to that call; its evidence path stays inspectable.</p></div><ol>{stages}</ol></div><div class="switch" role="group" aria-label="Compare fixture variants"><button type="button" data-mode="risky" aria-pressed="true" aria-controls="case-panels">Before · expression in script</button><button type="button" data-mode="hardened" aria-pressed="false" aria-controls="case-panels">After · data through env</button></div><p id="status" role="status" aria-live="polite">Before: 1 high-priority review candidate.</p><div id="case-panels">{''.join(panels)}</div><div class="boundary"><strong>What this demonstrates.</strong> Both fixture scans completed within the documented scope. The corrected fixture has zero findings and resolves the one prior fingerprint. This is a specific static regression case, not a certificate that an arbitrary workflow is safe. Conditions, dynamic environment writes, remote action bodies and runtime checkout identity remain unverified.<p>These are precomputed reports generated from checked-in fixtures. No code runs in this page. <a href="https://docs.github.com/en/actions/reference/security/secure-use">GitHub's secure-use guidance</a> explains the intermediate environment-variable pattern.</p></div><footer>Built by Andrés Bohórquez · MIT · <a href="https://github.com/andrsbv/workflow-trust-auditor/blob/main/docs/composite-casebook.md">Reproduce this case</a> · No external assets or telemetry.</footer></main><script>{SCRIPT}</script></body></html>'''


def outputs():
    before=scan_repository(ROOT/'examples/composite/risky')
    after=scan_repository(ROOT/'examples/composite/hardened')
    assert not before['incomplete'] and not after['incomplete'], 'Fixture coverage regressed'
    assert [f['rule_id'] for f in before['findings']]==['WTA001'], 'Expected one modeled injection candidate'
    assert len(before['files_analyzed'])==4 and len(before['calls'])==3
    assert not after['findings'], 'Corrected fixture unexpectedly produces findings'
    apply_baseline(after,before)
    assert len(after['resolved'])==1
    result={'composite-casebook.html':render(before,after)}
    for name,report in [('risky',before),('hardened',after)]:
        result[f'composite-{name}.html']=html_report(report)
        result[f'composite-{name}.json']=json.dumps(report,indent=2,ensure_ascii=True)+'\n'
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
    for name,content in outputs().items():
        path=ROOT/'docs'/name
        if args.check:
            if not path.exists() or path.read_text()!=content: raise SystemExit('Stale generated case: '+name)
        else: path.write_text(content)
    print('Casebook verified: 4 files, 3 calls, 1 candidate before, 0 after, 1 resolved fingerprint.')


if __name__=='__main__': main()
