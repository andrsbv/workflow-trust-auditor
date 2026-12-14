"""Self-contained assets for static HTML reports, including the optional review checklist."""

SCRIPT = r"""
const byId = id => document.getElementById(id);
const cards = Array.from(document.querySelectorAll('article'));
const checks = cards.map(card => card.querySelector('input'));
const report = byId('review').dataset.report;
const status = byId('status');
// Build the index from escaped report paths. The checklist format is unchanged.
const files = new Map();
let pathFilter = null, cursor = -1, lastEdit = null;
cards.forEach((card,i) => {
  const path = card.dataset.path;
  if (!files.has(path)) {
    const button = document.createElement('button');
    const name = document.createElement('span');
    const remaining = document.createElement('span');
    name.textContent = path;
    button.append(name, remaining);
    button.addEventListener('click', () => {
      pathFilter = pathFilter === path ? null : path;
      cursor = -1;
      filter();
    });
    files.set(path, {button, remaining, indexes: []});
    byId('files').append(button);
  }
  files.get(path).indexes.push(i);
});
byId('allFiles').onclick = () => { pathFilter=null; cursor=-1; filter(); };
function advance() {
  for (let step=1;step<=cards.length;step++) {
    const i = (cursor+step)%cards.length;
    if (cards[i].hidden || checks[i].checked) continue;
    cursor = i;
    cards[i].focus({preventScroll:true});
    cards[i].scrollIntoView({block:'start'});
    return;
  }
  byId('count').focus({preventScroll:true});
  byId('count').scrollIntoView({block:'nearest'});
}
byId('nextPending').onclick=advance;
function filter() {
  const q = byId('search').value.trim().toLowerCase();
  const s = byId('severity').value;
  const b = byId('state').value;
  const pendingOnly = byId('pending').checked;
  let visible = 0, reviewed = 0, pending = 0;
  cards.forEach((card,i) => {
    const checked = checks[i].checked;
    if (checked) reviewed++;
    card.hidden = (pathFilter !== null && pathFilter !== card.dataset.path) || (q && !card.textContent.toLowerCase().includes(q))
      || (s && card.dataset.severity !== s) || (b && card.dataset.state !== b)
      || (pendingOnly && checked);
    if (!card.hidden) { visible++; if (!checked) pending++; }
  });
  byId('count').textContent = visible + ' of ' + cards.length + ' findings shown · ' + reviewed + ' reviewed';
  byId('completion').value = reviewed;
  byId('nextPending').disabled = !pending;
  byId('undo').disabled = !lastEdit;
  byId('allFiles').setAttribute('aria-pressed', String(pathFilter === null));
  for (const [path, group] of files) {
    const count = group.indexes.filter(i => !checks[i].checked).length;
    group.remaining.textContent = count+' / '+group.indexes.length+' pending';
    group.button.setAttribute('aria-pressed',String(path === pathFilter));
    group.button.classList.toggle('done',!count);
  }
  byId('empty').hidden = visible !== 0;
  byId('save').disabled = cards.length === 0;
}
for (const id of ['search','severity','state','pending']) byId(id).addEventListener('input', filter);
checks.forEach((box,i) => box.addEventListener('change', () => {
  lastEdit={index:i, previous:!box.checked};
  cursor=i;
  status.textContent = 'Progress changed. Save to keep a copy.';
  filter();
  if(cards[i].hidden) advance();
}));
byId('undo').onclick=()=>{
  if(!lastEdit)return;
  checks[lastEdit.index].checked=lastEdit.previous;
  lastEdit=null;
  filter();
  status.textContent='Last change undone. Save to keep a copy.';
};
byId('reset').addEventListener('click', () => {
  for (const id of ['search','severity','state']) byId(id).value = '';
  byId('pending').checked = false;
  pathFilter=null;
  cursor=-1;
  filter();
});
byId('save').addEventListener('click', () => {
  const marks = checks.map(box => box.checked ? '1' : '0').join('');
  const data = JSON.stringify({format:'wta-review-v1', report, marks}) + '\n';
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([data], {type:'application/json'}));
  link.download = 'review-' + report.slice(0,10) + '.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  status.textContent = 'Checklist prepared. Open this same report to resume.';
});
byId('resume').addEventListener('click', () => byId('file').click());
byId('file').addEventListener('change', async event => {
  const input = event.target;
  const file = input.files[0];
  if (!file) return;
  input.value = '';
  try {
    if (file.size > 1024 + cards.length) throw new Error();
    const item = JSON.parse(await file.text());
    if (item.format !== 'wta-review-v1' || item.report !== report || Object.keys(item).length !== 3
        || typeof item.marks !== 'string' || item.marks.length !== cards.length
        || /[^01]/.test(item.marks)) throw new Error();
    lastEdit=null;
    // Never clear the user's existing progress when merging another checklist.
    checks.forEach((box,i) => { if (item.marks[i] === '1') box.checked = true; });
    filter();
    status.textContent = 'Checklist merged. Existing marks were kept.';
  } catch {
    status.textContent = 'Use a valid checklist from this exact report. No marks changed.';
  }
});
filter();
"""

STYLE = """
:root{--accent:#005d59;--muted:#495960;--line:#c9d2d2;--ink:#16222a;--paper:#f0f2f1}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
header,main{width:min(960px,92%);margin:auto}
header,.row,.filters,.tools,.progress{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
header{padding:14px 0;background:var(--ink);color:white;font-size:14px;box-shadow:0 0 0 100vmax var(--ink);clip-path:inset(0 -100vmax)}
header a{color:#9af2cd}
a{color:var(--accent);text-underline-offset:3px}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(25px,3.3vw,34px);letter-spacing:-.05em;line-height:1.2;margin-top:28px}
h2{font-size:21px;letter-spacing:-.03em}
.metrics{display:flex;flex-wrap:wrap;gap:6px 28px;margin:12px 0}
.metrics b{font:600 18px/1.6 ui-monospace,monospace}
.scope,.small,#status,footer,#count{font-size:13px;color:var(--muted)}
.scope{border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:17px}
.scope strong{color:var(--ink)}
.scope .warning,.high{color:#a12b20}
.tools{justify-content:flex-start;gap:8px}
label,button,input,select{font:inherit;color:inherit;min-width:0}
button,select,summary,input[type=checkbox]{cursor:pointer}
button,select,input[type=search]{padding:8px 12px;background:white;border:1px solid #aaaaba;border-radius:4px;font-size:14px}
button:hover{border-color:var(--accent);color:var(--accent)}
button.primary{background:var(--accent);border-color:var(--accent);color:white}
button.primary:hover{background:#064944}
:focus-visible{outline:3px solid #8975f5;outline-offset:3px}
.filters{justify-content:flex-start;align-items:end;padding:16px 0 12px}
.filters label{font-size:13px}
.filters label:first-child{flex:1 1 230px;min-width:0}
select,input[type=search]{display:block;width:100%;margin-top:4px}
input[type=checkbox]{width:16px;height:16px;accent-color:var(--accent);margin:0}
.check{display:flex;align-items:center;gap:7px;padding:8px 0;font-size:14px;cursor:pointer}
#reset{font-size:13px;background:none;color:var(--accent);border:0;text-decoration:underline;text-underline-offset:3px}
#status{margin-top:6px}
#empty{margin:24px 0}
article{padding:14px clamp(10px,2vw,24px);border:1px solid var(--line);border-left:4px solid #bd8219;background:white;margin:12px 0}
article[data-severity=high]{border-left-color:#ba393a}
article:has(input:checked){border-left-color:#1a7654}
article .row{background:#f1f4f3;padding:3px 9px}
.progress{font:13px ui-monospace,monospace;padding-block:9px}

.type{font:600 13px ui-monospace,monospace;letter-spacing:.02em}
.type:not(.high){color:#814b06}
h3{font-size:clamp(18px,2.5vw,23px);letter-spacing:-.025em;line-height:1.3;margin:4px 0 6px}
code,pre{font:13px/1.6 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
pre{white-space:pre-wrap}
.trace{padding:0;list-style:none;counter-reset:step;margin:18px 0}
.trace li{display:grid;grid-template-columns:30px minmax(0,1fr) minmax(0,1fr);gap:8px;border-top:1px solid var(--line);padding:9px 0;font-size:14px;counter-increment:step}
.trace li:last-child{border-bottom:1px solid var(--line)}
.trace li:before{content:counter(step,decimal-leading-zero);font:13px/1.65 ui-monospace,monospace;color:var(--accent)}
.trace code,.small{color:var(--muted)}
.fix{border-left:3px solid var(--accent);background:#e5f5ed;margin:16px 0;padding:12px 16px}
details{font-size:14px;margin-bottom:8px}
footer{margin:35px 0;border-top:1px solid var(--line);padding-top:16px}
article{scroll-margin-top:12px}
article:focus{outline:2px solid var(--accent);outline-offset:2px}
.by-file{border-top:1px solid var(--line);margin-top:11px;padding:12px 0}
.by-file h3{font-size:16px}
.by-file button{font-size:13px;border-color:transparent;text-align:left;padding:6px 9px}
.by-file button[aria-pressed=true]{background:var(--ink);color:white}
#files{max-height:194px;overflow-y:auto;margin-top:8px;border-bottom:1px solid var(--line)}
#files button{display:flex;justify-content:space-between;align-items:center;gap:15px;width:100%;border-top:1px solid var(--line);border-radius:0;font:13px/1.6 ui-monospace,monospace}
#files button:focus-visible{outline-offset:-3px}
#files button span:first-child{overflow-wrap:anywhere;min-width:0}
#files button span:last-child{flex:none}
#files button:hover:not([aria-pressed=true]){background:#deeae6}
#files .done:not([aria-pressed=true]) span:last-child{color:#15765b}
.progress>div:first-child{flex:1 1 265px}
#completion{display:block;margin-top:6px;width:100%;height:8px;accent-color:#15765b}
#nextPending{color:white;background:var(--accent)}
button:disabled{opacity:.55;cursor:default}
header,main{width:min(1150px,93%)}
#review{border-top:3px solid var(--ink);padding:16px 0 8px}
#review>.row:first-child h2{font:600 18px ui-monospace,monospace}
article{margin:0;border-bottom:0;padding-block:21px}
article:last-of-type{border-bottom:1px solid var(--line)}
#review .progress{border-top:1px solid var(--line);padding:12px 0}
#files{max-height:240px}
article .check{background:#f1f4f3}
@media(min-width:930px){
 #review:not([hidden]){display:grid;grid-template-columns:1.4fr 1fr;gap:2px 32px}
 #review>.row,#instructions,#status,#review .progress{grid-column:1/-1}
 .filters{align-content:start;display:grid;grid-template-columns:1fr 1fr;padding-block:10px}
 .filters label:first-child{grid-column:1/-1}
 .by-file{margin:0;border-top:0;border-left:1px solid var(--line);padding-left:20px;min-width:0}
 #files button{display:grid;grid-template-columns:minmax(0,1fr) auto;font-size:12px;gap:5px}
}
@media(max-width:640px){
  #files button{display:grid;gap:1px;grid-template-columns:minmax(0,1fr);font-size:12px}
  #files button span:last-child{font-size:11px}
  .progress .tools{width:100%;justify-content:space-between}

  header{font-size:13px}
  .filters{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:8px}
  .filters label:first-child{grid-column:1/-1}
  select,input[type=search]{padding:9px 4px}
  .trace li{grid-template-columns:25px minmax(0,1fr);gap:4px}
  .trace code{grid-column:2}
}
@media print{
  body{background:white}
  .filters,.tools,#status,#instructions,.by-file{display:none}
  .trace li,.fix{break-inside:avoid}
}
"""
