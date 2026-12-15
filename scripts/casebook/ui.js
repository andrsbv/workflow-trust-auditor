// The generator supplies the source, line numbers, patch and two measured counts.
const $ = id => document.getElementById(id);
const modes = [...$('modes').querySelectorAll('button')];
const labels = ['Event', 'Reusable workflow', 'Composite action', 'Shell step'];
const summaries = [
  ['The title arrives with the pull request', 'The entry workflow passes the event field to review.yml as a string called title. The author of the pull request controls its contents.'],
  ['The reusable workflow forwards title', 'The inspect job passes its input to a local composite action. The expression here is an input to another action.'],
  ['The relay calls a second action', 'The relay explicitly passes title to the renderer. The next file determines how the value reaches Bash.']
];
const endings = {
  original: ['The title becomes part of the script', 'Actions substitutes the expression before Bash parses the script. The double quotes around the expression are part of that same script.'],
  diff: ['Move the title out of the script', 'The red line inserts the title into Bash source. The three added lines put it in TITLE and read it as a quoted variable. The other three files stay unchanged.'],
  patched: ['Bash reads the value from TITLE', 'Actions assigns the title to an environment variable. The fixed script passes its value to printf as one argument. The matching fingerprint disappears from this scan.']
};
const fileURL = (file, mode) => 'https://github.com/andrsbv/workflow-trust-auditor/blob/main/examples/composite/' +
  (mode === 'patched' ? 'hardened/' : 'risky/') + file.path + '#L' + file.line;
const node = (kind, text, style) => {
  const el = document.createElement(kind);
  el.textContent = text;
  if (style) el.className = style;
  return el;
};
const last = example.files.length - 1;
const links = example.files.map((file, i) => {
  const a = document.createElement('a');
  a.append(node('span', labels[i]), node('strong', file.path.replace(/^\.github\/(actions|workflows)\//, '')),
           node('small', 'L' + file.line));
  $('route').append(a);
  return a;
});
const candidates = n => n + (n === 1 ? ' candidate' : ' candidates');
$('oldCount').textContent = candidates(example.before);
$('newCount').textContent = candidates(example.after);

// Only color a few YAML tokens. Keep all fixture content in text nodes.
function yaml(text) {
  const code = document.createElement('code');
  const match = /^(\s*(?:- )?)([\w-]+:)(.*)$/.exec(text);
  if (!match) { code.textContent = text; return code; }
  code.append(match[1], node('span', match[2], 'key'));
  for (const token of match[3].split(/(\$\{\{[^}]*\}\}|\$TITLE)/)) {
    code.append(token.startsWith('$') ? node('span', token, 'binding') : token);
  }
  return code;
}
function showLines(file, mode) {
  const fragment = document.createDocumentFragment();
  const revised = file.new.trimEnd().split('\n');
  const split = mode === 'split';
  const diff = mode === 'diff' || split;
  $('code').classList.toggle('split',split);
  if(split) {
    fragment.append(node('div','Original','side'),node('div','Patched','side'));
  }
  const lines = mode === 'patched' ? revised : file.old.trimEnd().split('\n');
  function row(num, mark, text, style) {
    const line = node('div', '', 'line ' + style);
    line.append(node('span', String(num), 'num'), node('span', mark, 'mark'), yaml(text));
    fragment.append(line);
  }
  let hidden=0;
  function gap(){
    if(!hidden)return;
    fragment.append(node('div', hidden+' unchanged line'+(hidden===1?'':'s'), 'gap'));
    hidden=0;
  }
  lines.forEach((text, i) => {
    const n = i + 1;
    const end=file.line+(mode==='patched'?example.additions-1:0);
    if($('context').checked && (n<file.line-2 || n>end+2)){hidden++;return}
    gap();
    if (diff && n === file.line) {
      row(n, '−', text, 'delete');
      revised.slice(i, i + example.additions).forEach((s,j) => {
        if (split && j) fragment.append(node('div','','spacer'));
        row(n+j, '+', s, 'add');
      });
    } else {
      const focus = n === file.line ||
        (mode === 'patched' && n > file.line && n < file.line + example.additions);
      if(split) row(n, '', text, 'before');
      row(diff && n > file.line ? n + example.additions - 1 : n, focus ? '›' : '', text, focus ? 'focus' : '');
    }
  });
  gap();
  $('code').replaceChildren(fragment);
}
function route() {
  // Each step preserves the selected rendering mode.
  const [key, requested] = location.hash.slice(1).split('/');
  let pos = example.files.findIndex(file => file.key === key);
  if (pos < 0) pos = last;
  const mode = modes.some(btn => btn.dataset.mode === requested) ? requested : 'diff';
  const file = example.files[pos], final = pos === last;
  const fragment = i => '#' + example.files[i].key + '/' + mode;
  links.forEach((a, i) => {
    a.href = fragment(i);
    if (i === pos) a.setAttribute('aria-current', 'step');
    else a.removeAttribute('aria-current');
  });
  const incoming=['github.event.pull_request.title','inputs.title','inputs.title','inputs.title'];
  const outgoing=['review.yml / title','relay / title','render / title','Bash source'];
  $('incoming').textContent=incoming[pos];
  $('outgoing').textContent=!final || mode==='original' ? outgoing[pos] :
    mode==='patched' ? 'TITLE in the environment' : 'Bash source vs. TITLE in the environment';
  $('position').textContent=(pos+1)+' / '+links.length;
  $('url').hidden=true;
  $('copy').textContent='Copy permalink';
  const target=new URL(location.protocol==='file:' ? 'https://andrsbv.github.io/andrsbv/demos/workflow-trust-casebook/' : location.href);
  target.hash=fragment(pos);
  $('copy').onclick=async()=>{
    try {
      await navigator.clipboard.writeText(target.href);
      $('copy').textContent='Link copied';
    } catch {
      $('url').value=target.href;
      $('url').hidden=false;
      $('url').select();
    }
  };
  $('code').onkeydown=e=>{
    if(e.ctrlKey || e.altKey || e.metaKey || e.shiftKey)return;
    const key=e.key.toLowerCase();
    if(key==='s') location.hash='render/split';
    else if(key==='d') location.hash='render/diff';
    else if(key==='j') location.hash=fragment((pos+1)%links.length);
    else if(key==='k') location.hash=fragment((pos+last)%links.length);
    else if(/^[1-4]$/.test(key)) location.hash=fragment(Number(key)-1);
    else return;
    e.preventDefault();
  };
  $('source').href = fileURL(file, mode);
  $('source').textContent = file.path;
  $('modes').hidden = !final;
  $('unchanged').hidden = final;
  modes.forEach(btn => btn.setAttribute('aria-pressed', String(btn.dataset.mode === mode)));
  showLines(file, final ? mode : 'original');
  const [headline, explain] = final ? endings[mode==='split'?'diff':mode] : summaries[pos];
  $('headline').textContent = headline;
  $('explain').textContent = explain;
  $('next').href = fragment(final ? 0 : pos+1);
  $('next').textContent = final ? 'Back to entry' : 'Next file';
}
for (const button of modes) {
  button.addEventListener('click', () => { location.hash = 'render/' + button.dataset.mode; });
}
$('download').addEventListener('click', () => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([example.patch], {type:'text/plain;charset=utf-8'}));
  a.download = 'wta-title.patch';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});
$('context').addEventListener('change',route);
window.addEventListener('hashchange', route);
route();
