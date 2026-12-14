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

test('incomplete rechecks distinguish omitted files and tools from clean results even after restore', async () => {
  const local = (name, data) => Object.assign(file(name, data), {webkitRelativePath: 'repo/' + name});
  const policy = local('SECURITY.md', '');
  const config = local('config.yml', 'privileged: true');
  const original = review.merge(null, [await scan([config,policy]),
    await review.sarif(report(run('Trivy', [issue]), run('zizmor', [issue])))]);
  Object.assign(original.items[0], {status: 'working', owner: '담당', note: '확인 중'});
  const partial = review.merge(review.restore(JSON.stringify(original)), [
    await scan([policy,local('other.yml', '')]), await review.sarif(report(run('Trivy', [])))]);
  assert.deepEqual(partial.items.map(i => [i.tool, i.change]),
    [['Security Tools','unassessed'], ['Trivy','absent'], ['zizmor','unassessed']]);
  assert.equal(partial.items[0].status, 'working');
  assert.equal(partial.items[0].owner, '담당');
  assert.equal(partial.items[0].note, '확인 중');
  assert.ok(!JSON.stringify(partial).includes('other.yml'));
  const full = review.merge(review.restore(JSON.stringify(partial)), [
    await scan([policy, local('config.yml', 'privileged: false')]),
    await review.sarif(report(run('Trivy', [issue]), run('zizmor', [issue])))]);
  assert.deepEqual(full.items.map(i => i.change), ['absent', 'back', 'same']);
  const missingPolicy = review.merge(null, [await scan([config])]);
  const addedPolicy = review.merge(missingPolicy, [await scan([config,policy])]);
  assert.equal(addedPolicy.items.find(i => i.rule === 'security-policy').change, 'absent');
});

test('invocations must be omitted or record a boolean success for each execution', async () => {
  const withRuns = invocations => report(run('zizmor',[issue]), {...run('Trivy', []), invocations});
  const ok = {executionSuccessful: true};
  for (const invalid of [null, {}, [null], [{}], [{executionSuccessful:'false'}],
    [{executionSuccessful:'true'}], [ok,{executionSuccessful:0}], [ok,{executionSuccessful:false}]]) {
    await assert.rejects(review.sarif(withRuns(invalid)));
  }
  assert.equal((await review.sarif(withRuns([ok]))).checked, 1);
  assert.equal((await review.sarif(withRuns([]))).checked, 1);
});

test('SARIF substitutions distinguish findings, including rule messages and escaped braces', async () => {
  const message = value => ({id: 'detail', arguments: [value]});
  const result = value => ({...issue, message: message(value)});
  const batch = (...values) => {
    const analysis = run('CodeQL', values.map(result));
    analysis.tool.driver.rules = [{id: 'X', messageStrings: {detail: {text: 'Missing {0} {{item}}'}}}];
    return review.sarif(report(analysis));
  };
  const a = review.merge(null, [await batch('one')]);
  Object.assign(a.items[0], {status: 'false', note: 'only one'});
  const b = review.merge(a, [await batch('one','two')]);
  assert.deepEqual(b.items.map(i => [i.title, i.status, i.note]), [
    ['Missing one {item}','false','only one'], ['Missing two {item}','open','']]);
  const direct = message => review.sarif(report(run('Tool',[{...issue, message}])));
  const valid = await direct({text: '{1}: {0} {0}', arguments: ['<value>', '$&']});
  assert.equal(valid.items[0].title, '$&: <value> <value>');
  for (const invalid of [{text:'{1}', arguments:['a']}, {text:'{0}', arguments:[null]},
    {text:'{0}', arguments:'abc'}, {text:'{0}{0}', arguments:['x'.repeat(2049)]}]) {
    await assert.rejects(direct(invalid));
  }
});

test('a changed workflow step cannot inherit a local dismissal or lose its review notes', async () => {
  const steps = uses => scan([file('build.yaml', uses)]);
  const old = review.merge(null, [await steps('- uses: demo/first@v1')]);
  Object.assign(old.items[0], {status:'false', owner:'qa', note:'exception for first'});
  const saved = review.restore(JSON.stringify(old));
  for (const uses of ['- uses: demo/second@v2', 'steps:\n  - uses: demo/second@v2']) {
    const current = review.merge(saved, [await steps(uses)]);
    const row = current.items.find(i => i.change !== 'absent');
    assert.equal(row.status,'open');
    assert.equal(row.owner,'qa');
    assert.equal(row.note,'exception for first');
    assert.ok(!JSON.stringify(current).includes('demo/second'));
  }
});

test('stops reading an oversized batch at the first unique row above the project limit', async () => {
  const batch = await review.sarif(report(run('CodeQL',[issue])));
  const initial = review.merge(null, [batch]);
  const saved = JSON.stringify(initial);
  function* input() {
    yield batch.items[0];
    for (let n = 0; n < 1000; n++) yield {...batch.items[0], line: 20 + n};
    assert.fail('continued after exceeding the project limit');
  }
  assert.throws(() => review.merge(initial,[{...batch,items:input()}]), /1,000/);
  assert.equal(JSON.stringify(initial),saved);
  const duplicates = await review.sarif(report(run('CodeQL', Array(1001).fill(issue))));
  assert.equal(duplicates.checked, 1001);
  assert.equal(review.merge(null,[duplicates]).items.length,1);
});

test('limits distinct findings during SARIF normalization, before later records are read', async () => {
  const results = Array.from({length: 1001}, (_, n) => ({ruleId:'A', message:{id:'note'},
    locations:[{physicalLocation:{region:{startLine:n+1}}}]}));
  const batch = run('CodeQL', results);
  batch.tool.driver.rules = [{id:'A',messageStrings:{note:{text:'shared title'}}}];
  await assert.rejects(review.sarif(report(batch)), /1,000/);
  results.pop();
  assert.equal((await review.sarif(report(batch))).checked,1000);
});
