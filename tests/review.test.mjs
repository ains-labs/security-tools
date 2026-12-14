import assert from 'node:assert/strict';
import test from 'node:test';
import {readFile} from 'node:fs/promises';
import * as review from '../docs/review.mjs';
import { scan } from '../docs/scan.mjs';

const file = (name, data) => Object.assign(new Blob([data]), {name});
const issue = {ruleId: 'X', level: 'error', message: {text: '<img src=x> No import'},
  locations: [{physicalLocation: {artifactLocation: {uri: 'a.yaml'}, region: {startLine: 8}}}]};
const run = (name, results) => ({tool: {driver: {name}}, results});
const report = (...runs) => file('scan.sarif', JSON.stringify({version: '2.1.0', runs}));

test('normalizes multiple SARIF runs, keeps plain messages and ignores non-findings', async () => {
  const first = run('Trivy', [issue, {...issue, kind: 'pass'}]);
  const second = run('zizmor', [{message: {text: 'demo'}, ruleIndex: 0}]);
  second.tool.driver.rules = [{id: 'CI-1', defaultConfiguration: {level: 'note'}}];
  const result = await review.sarif(report(first, second));
  assert.equal(result.source, 'sarif:scan.sarif');
  assert.deepEqual(result.items.map(i => [i.stage, i.tool, i.rule, i.level, i.line]),
    [[4, 'Trivy', 'X', 'error', 8], [5, 'zizmor','CI-1','note',0]]);
  assert.equal(result.items[0].title, '<img src=x> No import');
  assert.equal(result.items[0].path, 'a.yaml');
});

test('rejects malformed, failed or oversized runs instead of treating them as a clean scan', async () => {
  for (const invalid of [file('a','{'), file('a','{}'), report(), report(run('Trivy', null)),
    report(run('Trivy', [{}])), report({...run('Trivy',[]), invocations:[{executionSuccessful:false}]}),
    report(run('Trivy', [issue]), run('Other', [{...issue,level:'oops'}])), {...report(), size: 10485761}]) {
    await assert.rejects(review.sarif(invalid));
  }
});

test('rechecks only the named source; keeps notes without auto-closing reappearing items', async () => {
  const local = await scan([file('SKILL.md', 'incomplete')]);
  const external = await review.sarif(report(run('Trivy', [issue, issue])));
  const a = review.merge(null, [local, external]);
  assert.equal(a.items.length, 3);
  const observed = a.items.find(i => i.tool === 'Trivy');
  Object.assign(observed, {status:'verify', owner:'민', note:'pin'});
  Object.assign(a.checks[0], {status:'done', note:'checked'});
  const b = review.merge(a, [external]);
  assert.equal(b.items.find(i => i.tool === 'Trivy').status, 'open');
  assert.equal(b.checks[0].status, 'open');
  assert.equal(b.checks[0].note, 'checked');
  const c = review.merge(b, [await review.sarif(report(run('Trivy', [])))]);
  const gone = c.items.filter(i => i.change === 'absent');
  assert.equal(gone.length, 1);
  assert.equal(gone[0].note, 'pin');
  assert.equal(observed.status, 'verify');
  assert.equal(c.sources.find(s => s.source === 'local').round, 1);
  const d = review.merge(c, [external]);
  const again = d.items.find(i => i.tool === 'Trivy');
  assert.deepEqual([again.change,again.owner,again.note,again.status], ['back','민','pin','open']);
  assert.throws(() => review.merge(a, [{...local, label:'Other'}]));
  assert.throws(() => review.merge(a, [external, external]));
});

test('restores only validated report fields, with reasons required for exceptions and manual attestation', async () => {
  const state = review.merge(null, [await review.sarif(report(run('zizmor', [issue])))]);
  const decode = obj => review.restore(JSON.stringify(obj));
  state.items[0].status = 'false';
  assert.throws(() => decode(state));
  state.items[0].note = 'verified';
  state.items[0].owner = 'a';
  assert.deepEqual(decode(state), state);
  const bad = field => ({...state, items: [{...state.items[0], ...field}]});
  for (const problem of [{stage: 9}, {title: {}}, {source:'local'}, {line: -1}, {status:'bogus'}, {level:'unknown'}]) {
    assert.throws(() => decode(bad(problem)));
  }
  assert.ok(!JSON.stringify(decode(bad({snippet:'NO EXPORT'}))).includes('NO EXPORT'));
  state.checks[3].status = 'done';
  assert.throws(() => decode(state));
  state.checks[3].note = 'reviewed';
  assert.deepEqual(decode(state), state);
  assert.throws(() => decode({...state, checks:[]}));
  assert.throws(() => decode({...state, items: [...state.items, ...state.items]}));
});

test('report size and source limits cannot leave a review that fails to reopen', async () => {
  const source = await review.sarif(report(run('Trivy', [issue])));
  assert.throws(() => review.merge(null, Array.from({length:51}, (_, i) => ({...source, source:`sarif:${i}`, label:`${i}`}))));
  assert.throws(() => review.merge(null, [{...source,items:Array.from({length:1001},(_,i)=>({...source.items[0],line:i}))}]));
  const initial = review.merge(null, [source]);
  initial.items[0].status = 'false';
  initial.items[0].note = 'accepted';
  const more = await review.sarif(report(run('Trivy', [{...issue, level:'warning'},issue])));
  const current = review.merge(initial,[more]);
  assert.equal(current.items[0].level, 'error');
  assert.equal(current.items[0].status, 'false');
});

test('published examples import across stages and compare only the two release reports', async () => {
  async function sample(path) {
    const data = await readFile(new URL(`../docs/examples/${path}`, import.meta.url));
    return review.sarif(file(path.split('/').pop(), data));
  }
  const initial = review.merge(null, [await sample('demo-skill.sarif'), await sample('demo-audit.sarif'),
    await sample('before/demo-release.sarif')]);
  assert.deepEqual(initial.items.map(i => [i.stage, i.tool, i.level]), [
    [1, 'Cisco skill-scanner', 'warning'], [3, 'CodeQL', 'note'], [4, 'Trivy', 'warning'], [5, 'zizmor', 'error']
  ]);
  const revised = review.merge(initial, [await sample('after/demo-release.sarif')]);
  assert.deepEqual(revised.sources.map(s => s.round), [1, 1, 2]);
  assert.deepEqual(revised.items.filter(i => i.source === 'sarif:demo-release.sarif')
    .map(i => [i.rule, i.change]), [['DEMO-IMAGE', 'same'], ['DEMO-PERMISSIONS', 'absent'], ['DEMO-PIN', 'new']]);
  assert.ok(revised.items.every(i => i.title.startsWith('[예시]') && i.line > 0));
});
