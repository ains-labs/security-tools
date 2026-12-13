import {isAudit, stages} from './stages.mjs';

const flow = document.querySelector('#flow');
const expand = document.querySelector('#expand');
const rows = stages.map(([name, , tools, evidence, target, checks], index) => {
  const row = document.querySelector('#layer').content.firstElementChild.cloneNode(true);
  const n = index + 1;
  row.id = `stage-${n}`;
  row.classList.toggle('audit', isAudit(n));
  row.querySelector('b').textContent = `0${n}`;
  row.querySelector('small').textContent = isAudit(n) ? '탐지·감사' : '보호·검증';
  row.querySelector('strong').textContent = name;
  row.querySelector('.scope').textContent = target;
  row.querySelector('.mark').setAttribute('href', `#mark-${n}`);
  const list = row.querySelector('.tools');
  for (const tool of tools.split(' · ')) {
    const label = document.createElement('span');
    label.textContent = tool;
    list.append(label);
  }
  const [local, manual] = row.querySelectorAll('p');
  local.textContent = checks;
  manual.textContent = evidence;
  const link = row.querySelector('a');
  link.href = `#${row.id}`;
  link.setAttribute('aria-label', `${name} 단계 링크`);
  flow.append(row);
  return row;
});

function updateLabel() {
  expand.textContent = rows.every(row => row.open) ? '모두 접기' : '모두 펼치기';
}
expand.onclick = () => {
  const open = !rows.every(row => row.open);
  for (const row of rows) row.open = open;
  updateLabel();
};
flow.addEventListener('toggle', updateLabel, true);

function reveal() {
  const target = rows.find(row => `#${row.id}` === location.hash);
  if (target) {
    target.open = true;
    target.scrollIntoView({block: 'nearest'});
  }
}
window.addEventListener('hashchange', reveal);
reveal();
