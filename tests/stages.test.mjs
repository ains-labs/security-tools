import test from 'node:test';
import assert from 'node:assert/strict';
import {isAudit, stages} from '../docs/stages.mjs';

test('the workbench and diagram map each numbered check to the correct tools and evidence', () => {
  assert.deepEqual([1, 2, 3, 4, 5, 6].filter(isAudit), [3, 4, 5]);
  assert.deepEqual(stages.map(s => s[0]), [
    '반입 검증', '런타임 격리', '전체 감사', '인프라·공급망', '변경분 리뷰·CI 게이트', '재검증·트리아지'
  ]);
  const tools = [/Cisco skill-scanner.*SkillSpector/, /allowed-tools.*네트워크/, /security-audit-skill.*static-analysis/,
    /Checkov.*kube-bench.*Trivy/, /Alibaba Open Code Review.*\/security-review.*zizmor.*agentic-actions-auditor/, /fp-check.*SARIF/];
  stages.forEach(([name, label, references, manual, scope, local], i) => {
    assert.match(references, tools[i]);
    assert.ok(label && manual && scope && local && local !== manual, name);
  });
});
