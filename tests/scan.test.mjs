import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../docs/scan.mjs';

function file(path, text = '') {
  return Object.assign(new Blob([text]), {name: path.split('/').pop(), webkitRelativePath: path.includes('/') ? path : ''});
}

test('reads only the skill header, distinguishes missing limits from unrestricted access', async () => {
  const skill = tools => file('SKILL.md', `---\nname: example\ndescription: check\n${tools}\n---\nallowed-tools: *\nprivate body`);
  const open = await scan([skill('allowed-tools: "*"')]);
  assert.deepEqual(open.items.map(x => [x.stage, x.rule, x.level, x.line]), [[2, 'tools-wide', 'error', 4]]);
  assert.ok(!JSON.stringify(open).includes('private body'));
  assert.equal((await scan([skill('allowed-tools:\n  - Read')])).items.length, 0);
  const none = await scan([file('SKILL.md', '# No header')]);
  assert.deepEqual(none.items.map(x => x.rule), ['skill-info', 'tools-missing']);
});

test('audits script inventory and dependency lock scope, not script or secret content', async () => {
  const script = file('demo/scripts/report.py', 'PRIVATE');
  script.arrayBuffer = script.text = () => assert.fail('read script');
  const root = [script, file('demo/app/package.json'), file('demo/.git/scripts/test.sh'), file('demo/node_modules/a/package.json')];
  const batch = await scan(root);
  assert.equal(batch.label, 'demo');
  assert.deepEqual(batch.items.map(i => i.rule).sort(), ['lock-missing', 'script', 'security-policy']);
  assert.equal(batch.skipped, 2);
  const covered = await scan([...root, file('demo/.github/SECURITY.md'), file('demo/pnpm-lock.yaml')]);
  assert.deepEqual(covered.items.map(i => i.rule), ['script']);
  assert.deepEqual((await scan([file('package.json')])).items.map(i => i.rule), ['lock-unknown']);
});

test('identifies configuration evidence at the first applicable line, not comments or pinned references', async () => {
  const workflow = 'repo/.github/workflows/test.yml';
  const docker = 'repo/Dockerfile';
  const hash = 'a'.repeat(40);
  const issue = await scan([file(workflow, `permissions: write-all\nsteps:\n - uses: actions/checkout@v4\n - uses: team/build@main`),
    file(docker, 'FROM alpine:latest'), file('repo/config.yaml','  privileged: true # check')]);
  assert.deepEqual(issue.items.filter(x => x.stage > 3).map(x => [x.rule,x.line]),
    [['ci-write',1],['ci-pin',3],['image-pin',1],['privileged',1]]);
  const clean = await scan([file(workflow, `# permissions: write-all\n - uses: actions/checkout@${hash} # v4\n - uses: ./local`),
    file(docker, `FROM node@sha256:${'a'.repeat(64)} AS build\nFROM scratch`), file('repo/SECURITY.md')]);
  assert.deepEqual(clean.items, []);
});

test('does not count an empty, oversized, duplicate or unreadable selection as clean', async () => {
  await assert.rejects(scan([]));
  await assert.rejects(scan([file('repo/image.jpg')]));
  await assert.rejects(scan([file('SKILL.md'), file('SKILL.md')]));
  await assert.rejects(scan([file('SKILL.md', 'a'.repeat(524289))]));
  await assert.rejects(scan([file('bad.yml', '\0binary')]));
  const mixed = await scan([file('README.md'), file('SKILL.md')]);
  assert.equal(mixed.skipped, 1);
});

test('workflow YAML takes precedence over Dockerfile and Containerfile prefixes', async () => {
  for (const name of ['dockerfile-lint.yml', 'Dockerfile.yaml','Containerfile.build.yml']) {
    const batch = await scan([file(`repo/.github/workflows/${name}`, 'permissions: write-all\n- uses: demo/tool@v1')]);
    assert.deepEqual(batch.items.filter(i => i.stage === 5).map(i => i.rule), ['ci-write', 'ci-pin']);
  }
  const docker = await scan([file('Dockerfile.dev','FROM demo:latest')]);
  assert.equal(docker.items[0].rule,'image-pin');
});
