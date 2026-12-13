import {scan} from './scan.mjs';
import {levels, merge, restore, sarif} from './review.mjs';

const $ = id => document.getElementById(id);
const stages = [
  ['반입 검증', '출처와 원본', 'Cisco skill-scanner · SkillSpector', '배포처와 고정 버전을 확인하고 SKILL.md와 스크립트를 검토한 근거를 남기세요.'],
  ['런타임 격리', '샌드박스와 권한', 'allowed-tools · 네트워크 제한', '실행 환경에서 도구·파일·네트워크 권한이 제한되는지 확인하세요. 선언만으로는 격리되지 않습니다.'],
  ['전체 감사', '감사 범위와 주기', 'Cloudflare security-audit-skill · Trail of Bits', '전체 저장소 감사 일자와 사용한 도구, 분석에서 제외된 경로를 기록하세요.'],
  ['인프라·공급망', '구성 및 빌드 출처', 'Checkov · kube-bench · Trivy', '해당하는 IaC와 K8s 정책, SBOM과 배포 산출물의 출처 증명(SLSA)을 확인하세요.'],
  ['변경분 리뷰·CI 게이트', '변경 승인과 차단', 'Open Code Review · zizmor · agentic-actions-auditor', '변경분 검토 기록과 필수 검사가 실패할 때 병합이 차단되는지 확인하세요.'],
  ['재검증·트리아지', '오탐 근거와 재점검', 'fp-check · 독립 검토 · SARIF', '수정 전후의 검사 범위를 대조하고 오탐 근거와 독립 검토 결과를 기록하세요.']
];
const priority = {error: '높음', warning: '주의', note: '참고'};
const states = {open: '미조치', working: '조치 중', verify: '재검증 대기', false: '오탐'};
const confirmStates = {open: '미확인', done: '확인 완료'};
const changes = {new: '신규', same: '재검출', back: '재발견', absent: '미검출'};
let state, demo, dirty, editing;
let stage = 0, manual = false, limit = 40;

function el(tag, content, css = '') {
  const node = document.createElement(tag);
  node.className = css;
  node.textContent = content;
  return node;
}

function options(field, labels) {
  field.replaceChildren(...Object.entries(labels).map(([value, label]) => new Option(label, value)));
}

function show(next, sample = false, changed = false) {
  state = next;
  demo = sample;
  editing = null;
  dirty = changed;
  $('sourceList').replaceChildren();
  $('editor').reset();
  for (const id of ['itemTitle','itemStage','location','advice']) $(id).textContent = '';
  $('error').textContent = '';
  select(0);
}

function select(n, checks = n === 6) {
  stage = n;
  manual = checks;
  $('search').value = $('severity').value = '';
  $('severity').hidden = manual;
  options($('filter'), {'': '상태 전체', ...(manual ? confirmStates : {...states, absent: '미검출'})});
  render();
}

function needsReview(i) {
  return i.change !== 'absent' && i.status !== 'false';
}

function render(keepFocus = false) {
  const items = state?.items ?? [];
  const local = state?.sources.find(s => s.source === 'local');
  const reports = state?.sources.filter(s => s.source !== 'local') ?? [];
  const pending = items.filter(needsReview);
  const done = state?.checks.filter(c => c.status === 'done').length ?? 0;
  $('demo').hidden = !demo;
  $('project').textContent = local?.label ?? reports[0]?.label ?? '점검할 폴더나 파일을 선택하세요.';
  const parts = [];
  if (local) parts.push(`파일 ${local.checked}개 확인 · ${local.skipped}개 제외`, `${local.round}회차`);
  if (reports.length) parts.push(`SARIF ${reports.length}개`);
  if (dirty) parts.push('저장 전');
  $('coverage').textContent = parts.join('  /  ');
  $('reset').textContent = state ? '새 점검' : '예시 보기';
  $('sources').disabled = $('manual').disabled = !state;
  $('save').disabled = !state || demo;
  $('save').title = demo ? '내 파일을 점검한 뒤 저장할 수 있습니다.' : '비공개 JSON으로 저장';
  $('all').setAttribute('aria-pressed', !stage);
  for (const [i, button] of [...$('stages').children].entries()) {
    const count = i === 5 ? pending.length : pending.filter(x => x.stage === i + 1).length;
    button.querySelector('b').textContent = state ? count : '–';
    button.setAttribute('aria-pressed', stage === i + 1);
  }
  const counts = levels.map(k => pending.filter(x => x.level === k).length);
  $('stats').replaceChildren(...['검토 필요', ...Object.values(priority)].map((title, i) => {
    const block = el('div', '', levels[i-1] ?? 'total');
    block.append(el('span', title), el('strong', state ? [pending.length, ...counts][i] : '–'));
    return block;
  }));
  $('alerts').textContent = `점검 결과 ${items.length}`;
  $('manual').textContent = `직접 확인 ${done}/6`;
  $('alerts').setAttribute('aria-pressed', !manual);
  $('manual').setAttribute('aria-pressed', manual);
  $('stageLabel').textContent = stage ? stages[stage-1][0] : '전체 단계';
  list(keepFocus, keepFocus);
}

function list(more = false, keepFocus = false) {
  if (!more) limit = 40;
  const results = $('results');
  const q = $('search').value.trim().toLowerCase();
  const level = $('severity').value, status = $('filter').value;
  const rows = (manual ? state?.checks : state?.items) ?? [];
  const matches = rows.filter(i => {
    if (stage && (manual || stage !== 6) && stage !== i.stage) return false;
    if (!manual && level && level !== i.level) return false;
    if (status && status !== (i.change === 'absent' ? 'absent' : i.status)) return false;
    return [...stages[i.stage-1],i.title,i.path,i.tool,i.rule,i.owner,i.note].join(' ').toLowerCase().includes(q);
  });
  if (!manual) matches.sort((a,b) => Number(needsReview(b)) - Number(needsReview(a)) || levels.indexOf(a.level) - levels.indexOf(b.level));
  results.replaceChildren();
  for (const i of matches.slice(0, limit)) {
    const [name, title, tools] = stages[i.stage-1];
    const row = el('button', '', 'result');
    const info = el('span', '', 'info');
    const badge = el('span', manual ? `0${i.stage}` : priority[i.level], `badge ${i.level ?? 'check'}`);
    const missing = i.change === 'absent';
    const again = i.change && i.change !== 'new' && !missing ? changes[i.change] + ' · ' : '';
    const location = i.path + (i.line ? `:${i.line}` : '');
    info.append(el('strong', manual ? `${name} · ${title}` : i.title),
      el('small', manual ? tools : `${again}${i.source === 'local' ? name : i.tool}  /  ${location}`));
    const tail = el('span', missing ? changes.absent : (manual ? confirmStates : states)[i.status], `state ${missing ? 'absent' : i.status}`);
    if (i.owner) tail.append(el('small', i.owner));
    row.append(badge, info, tail);
    row.onclick = () => editItem(i);
    results.append(row);
  }
  $('more').hidden = matches.length <= limit;
  if (keepFocus) ($('results').children[matches.indexOf(editing)] ?? $('search')).focus();
  $('message').textContent = !state ? '파일을 선택하거나 외부 도구의 SARIF 결과를 추가하세요.'
    : !matches.length ? (q || status || level ? '일치하는 항목이 없습니다.' : '표시할 결과가 없습니다. 안전 판정은 아닙니다. 직접 확인 항목과 검사 범위를 살펴보세요.')
    : manual ? '직접 검토한 근거를 남기세요. 입력이 바뀌면 다시 확인해야 합니다.'
    : stage === 6 ? '전체 결과를 검토합니다. 같은 범위를 다시 선택하면 출처별로 비교합니다.' : '';
}

function editItem(i) {
  editing = i;
  const [name, title, tools, guidance] = stages[i.stage-1];
  $('itemStage').textContent = manual ? name : `${name} · ${priority[i.level]} · ${changes[i.change]}`;
  $('itemTitle').textContent = manual ? title : i.title;
  $('location').textContent = manual ? tools : `${i.tool} / ${i.rule} / ${i.path}${i.line ? ':' + i.line : ''}` +
    (i.source !== 'local' ? ` (${i.source.slice(6)})` : '');
  $('advice').textContent = i.change === 'absent' ? '이번에는 검출되지 않았습니다. 파일 누락이나 범위 변경일 수도 있으므로 이전 결과와 대조하세요.' : manual ? guidance : i.advice;
  options($('status'), manual ? confirmStates : states);
  $('status').disabled = i.change === 'absent';
  $('status').value = i.status;
  $('note').value = i.note;
  $('owner').value = i.owner;
  $('note').setCustomValidity('');
  $('detail').showModal();
}

$('editor').onsubmit = e => {
  e.preventDefault();
  const status = $('status').value, note = $('note').value.trim();
  if (['false','done'].includes(status) && !note) {
    $('note').setCustomValidity('판단 근거를 남겨 주세요.');
    $('note').reportValidity();
    return;
  }
  Object.assign(editing, {status, note, owner: $('owner').value.trim()});
  dirty = !demo;
  $('detail').close();
  render(true);
};
$('note').oninput = $('status').onchange = () => $('note').setCustomValidity('');
$('cancel').onclick = () => $('detail').close();
$('all').onclick = () => select(0);
$('manual').onclick = () => select(stage, true);
$('alerts').onclick = () => select(stage, false);
$('more').onclick = () => { limit += 40; list(true); $('results').children[limit - 40]?.focus(); };
for (const id of ['filter','search','severity']) $(id).oninput = () => list();
$('help').onclick = () => $('guide').showModal();
for (const button of document.querySelectorAll('[data-close]')) button.onclick = () => button.closest('dialog').close();
$('sources').onclick = () => {
  $('sourceList').replaceChildren();
  for (const s of state.sources) {
    const description = s.source === 'local' ? '파일' : 'SARIF 결과';
    $('sourceList').append(el('h3', `${s.label} / ${s.round}회차`),
      el('p', `${new Date(s.date).toLocaleString('ko-KR')} · ${description} ${s.checked}개 / 제외 ${s.skipped}개`));
  }
  $('history').showModal();
};

function canReplace() {
  return !state || demo || confirm('현재 점검을 닫을까요? 저장하지 않은 내용은 사라집니다.');
}

async function load(id, files) {
  if (id === 'restore') {
    if (files[0].size > 52428800) throw new Error('보고서는 50 MiB 이하만 열 수 있습니다.');
    const restored = restore(await files[0].text());
    if (canReplace()) show(restored);
    return;
  }
  const batches = [];
  if (id === 'external') {
    if (files.length > 50 || files.reduce((n,f) => n + f.size, 0) > 20971520) throw new Error('SARIF는 한 번에 50개, 합계 20 MiB 이하로 선택하세요.');
    for (const file of files) batches.push(await sarif(file));
  } else batches.push(await scan(files));
  const prior = demo ? null : state;
  const next = merge(prior, batches);
  if (prior && batches.some(b => prior.sources.some(s => s.source === b.source)) &&
      !confirm('같은 대상의 재점검인가요? 이름이 같은 출처의 결과를 비교합니다. 다른 프로젝트라면 취소 후 새 점검을 시작하세요.')) return;
  show(next, false, true);
}

for (const button of document.querySelectorAll('[data-input]')) {
  const input = $(button.dataset.input);
  button.onclick = () => input.click();
  input.onchange = async () => {
    const files = [...input.files];
    input.value = '';
    if (!files.length || document.body.inert) return;
    document.body.inert = true;
    document.body.setAttribute('aria-busy','true');
    $('message').textContent = '입력을 확인하고 있습니다…';
    $('error').textContent = '';
    try {
      await load(input.id, files);
    } catch (e) {
      $('error').textContent = (e.constructor === Error ? e.message : '파일을 읽지 못했습니다. UTF-8 인코딩과 JSON 형식을 확인하세요.') + ' 이전 기록은 유지됩니다.';
    } finally {
      list();
      document.body.inert = false;
      document.body.removeAttribute('aria-busy');
      button.focus({preventScroll:true});
    }
  };
}

$('save').onclick = () => {
  if (!confirm('파일 경로, 외부 도구 메시지, 담당자와 메모가 포함된 JSON입니다. 비공개 위치에 저장할까요?')) return;
  const link = document.createElement('a');
  link.download = 'security-review.json';
  link.href = URL.createObjectURL(new Blob([JSON.stringify(state, null, 2)], {type:'application/json'}));
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  dirty = false;
  render();
};
window.onbeforeunload = e => {
  if (dirty) { e.preventDefault(); e.returnValue = true; }
};

for (const [i, [name, detail]] of stages.entries()) {
  const button = el('button','',i >= 2 && i <= 4 ? 'detect' : 'protect');
  const plate = el('span', '', 'plate');
  plate.setAttribute('aria-hidden','true');
  plate.append(el('span',`0${i + 1}`));
  const caption = el('span', name);
  caption.append(el('small',detail));
  button.append(plate, caption, el('b',''));
  button.onclick = () => {
    select(i + 1, !!state && i === 5);
    if (matchMedia('(max-width: 850px)').matches) $('stats').scrollIntoView();
  };
  $('stages').append(button);
}

async function example() {
  const sample = {
    'SKILL.md': '---\nname: demo-agent\ndescription: 보고서 정리\nallowed-tools: "*"\n---',
    'scripts/report.py': '',
    'Dockerfile': 'FROM node:22',
    'package.json': '{}',
    '.github/workflows/build.yml': 'permissions: write-all\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4'
  };
  const files = Object.entries(sample).map(([path, content]) => ({name:path.split('/').pop(),
    webkitRelativePath: 'demo-agent/' + path, size: content.length, arrayBuffer: () => new TextEncoder().encode(content)}));
  show(merge(null, [await scan(files)]), true);
}
$('reset').onclick = () => {
  if (!state) example();
  else if (canReplace()) show(null);
};
await example();
