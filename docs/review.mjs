function requireValid(ok) {
  if (!ok) throw new Error('형식 또는 점검 범위를 확인하세요. SARIF 2.1.0이나 이 앱에서 저장한 보고서가 필요합니다.');
}

function text(value, max = 1024, optional = false) {
  requireValid(typeof value === 'string' && value.length <= max && (optional || value.trim()));
  return value;
}

function count(n) {
  requireValid(Number.isSafeInteger(n) && n >= 0);
  return n;
}

export const levels = ['error', 'warning', 'note'];

function stageOf(tool) {
  if (/skill[-_ ]?scanner|skillspector/i.test(tool)) return 1;
  if (/checkov|trivy|kube-bench/i.test(tool)) return 4;
  if (/zizmor|agentic-actions|open code review/i.test(tool)) return 5;
  return 3;
}

export async function sarif(file) {
  if (file.size > 10485760) throw new Error('SARIF 파일은 10 MiB 이하로 나눠 주세요.');
  const doc = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(await file.arrayBuffer()));
  requireValid(doc?.version === '2.1.0' && Array.isArray(doc.runs) && doc.runs.length);
  const items = [];
  let skipped = 0;
  for (const run of doc.runs) {
    const driver = run?.tool?.driver;
    const tool = text(driver?.name, 200);
    requireValid(Array.isArray(run.results) && !run.externalPropertyFileReferences?.results);
    requireValid(!run.invocations?.some(inv => inv.executionSuccessful === false));
    const rules = new Map((driver.rules ?? []).map(r => [r.id, r]));
    for (const result of run.results) {
      if (['pass','notApplicable'].includes(result.kind) || result.baselineState === 'absent') {
        skipped++;
        continue;
      }
      const def = rules.get(result.ruleId) ?? driver.rules?.[result.ruleIndex];
      const rule = text(result.ruleId ?? def?.id ?? 'SARIF', 300);
      const level = result.level ?? def?.defaultConfiguration?.level ?? 'warning';
      requireValid(levels.includes(level) || level === 'none');
      const loc = result.locations?.[0]?.physicalLocation;
      const artifact = loc?.artifactLocation;
      const path = text(artifact?.uri ?? run.artifacts?.[artifact?.index]?.location?.uri ?? '위치 정보 없음');
      const line = count(loc?.region?.startLine ?? 0);
      const title = text(result.message?.text ?? result.message?.markdown ?? def?.messageStrings?.[result.message?.id]?.text, 4096);
      items.push({tool, rule, title, path, line, stage: stageOf(tool), level: level === 'none' ? 'note' : level,
        advice: '외부 도구가 기록한 메시지입니다. 원본 보고서의 규칙과 위치를 대조하고 같은 범위로 다시 점검하세요.'});
    }
  }
  return {source: 'sarif:' + file.name, label: file.name, checked: items.length, skipped, items};
}

const changeTypes = ['new', 'same', 'absent', 'back'];
const blank = {status: 'open', owner: '', note: ''};

function key(item) {
  const {source, tool, rule, path, line, title} = item;
  // shortcut: 외부 결과는 위치·메시지까지 일치시킨다. 이동 추적에는 도구별 지문이 필요하다.
  return JSON.stringify(source === 'local' ? [source, rule, path] : [source, tool, rule, path, line, title]);
}

export function merge(previous, batches) {
  const sources = new Map(previous?.sources.map(s => [s.source, s]));
  const items = new Map(previous?.items.map(i => [key(i), i]));
  const active = new Set();
  const seen = new Set();
  for (const {source, label, checked, skipped, items: incoming} of batches) {
    if (active.has(source)) throw new Error('같은 이름의 보고서는 한 번에 하나씩 선택하세요.');
    active.add(source);
    text(label, source === 'local' ? 1024 : 255);
    const old = sources.get(source);
    if (old && old.label !== label) throw new Error('다른 대상을 선택했습니다. 보고서를 저장한 뒤 새 점검을 시작하세요.');
    sources.set(source, {source, label, checked, skipped, round: (old?.round ?? 0) + 1, date: Date.now()});
    if (sources.size > 50) throw new Error('점검 출처는 50개까지 병합할 수 있습니다.');
    const unique = new Map();
    for (const item of incoming) {
      const id = key({...item, source});
      const duplicate = unique.get(id);
      if (!duplicate || levels.indexOf(item.level) < levels.indexOf(duplicate.level)) unique.set(id, item);
    }
    for (const [id, item] of unique) {
      const prior = items.get(id);
      seen.add(id);
      const change = !prior ? 'new' : prior.change === 'absent' ? 'back' : 'same';
      const row = {...blank, ...prior, ...item, source, change};
      if (change === 'back' || row.status === 'verify' || prior?.level !== row.level) row.status = 'open';
      items.set(id, row);
      if (items.size > 1000) throw new Error('기록 1,000건을 초과합니다. 점검 범위를 좁혀 주세요.');
    }
  }
  for (const [id, item] of items) {
    if (active.has(item.source) && !seen.has(id)) items.set(id, {...item, change: 'absent'});
  }
  const checks = Array.from({length: 6}, (_, i) => ({...blank, ...previous?.checks[i], stage: i + 1, status: 'open'}));
  return {version: 'ains-review/1', sources: [...sources.values()], items: [...items.values()], checks};
}

export function restore(json) {
  const doc = JSON.parse(json);
  requireValid(doc?.version === 'ains-review/1' && Array.isArray(doc.sources) && doc.sources.length > 0 && doc.sources.length <= 50);
  requireValid(Array.isArray(doc.items) && doc.items.length <= 1000 && Array.isArray(doc.checks) && doc.checks.length === 6);
  const names = new Set();
  const sources = doc.sources.map(({source, label, date, checked, skipped, round}) => {
    requireValid((source === 'local' || source === 'sarif:' + text(label, 255)) && !names.has(source));
    names.add(source);
    requireValid(count(date) <= 8640000000000000 && count(round) > 0);
    return {source, label: text(label), date, checked: count(checked), skipped: count(skipped), round};
  });
  function record({stage, status, owner, note}, manual) {
    requireValid((manual ? ['open','done'] : ['open','working','verify','false']).includes(status));
    return {stage, status, owner: text(owner, 60, true), note: text(note, 600, !['done','false'].includes(status))};
  }
  const checks = doc.checks.map((c, i) => {
    requireValid(c.stage === i + 1);
    return record(c, true);
  });
  const items = doc.items.map(i => {
    const {stage, source, level, change} = i;
    requireValid(count(stage) >= 1 && stage <= 5 && names.has(source) && levels.includes(level) && changeTypes.includes(change));
    return {...record(i, false), source, level, change, line: count(i.line), path: text(i.path),
      rule: text(i.rule, 300), tool: text(i.tool, 200), title: text(i.title, 4096), advice: text(i.advice)};
  });
  requireValid(new Set(items.map(key)).size === items.length);
  return {version: doc.version, sources, items, checks};
}
