export const isAudit = stage => stage >= 3 && stage <= 5;

export const stages = [
  ['반입 검증', '출처와 원본', 'Cisco skill-scanner · SkillSpector',
    '배포처와 고정 버전을 확인하고 SKILL.md와 스크립트를 검토한 근거를 남기세요.',
    '출처 · SKILL.md · 스크립트', '스킬 이름과 설명 누락을 찾고 검토할 스크립트의 경로를 표시합니다. 스크립트는 실행하지 않습니다.'],
  ['런타임 격리', '샌드박스와 권한', 'allowed-tools · 네트워크 제한',
    '실행 환경에서 도구·파일·네트워크 권한이 제한되는지 확인하세요. 선언만으로는 격리되지 않습니다.',
    '샌드박스 · 최소 권한', 'SKILL.md의 allowed-tools 선언이 비었거나 와일드카드를 포함하는지 살펴봅니다.'],
  ['전체 감사', '감사 범위와 주기', 'Cloudflare security-audit-skill · Trail of Bits static-analysis',
    '전체 저장소 감사 일자와 사용한 도구, 분석에서 제외된 경로를 기록하세요.',
    '저장소 전체 · 심층 · 주기', '폴더의 보안 정책 문서 유무를 확인하고 일반 SARIF 결과를 모읍니다. 소스 전체를 분석하지는 않습니다.'],
  ['인프라·공급망', '구성 및 빌드 출처', 'Checkov · kube-bench · Trivy',
    '해당하는 IaC와 K8s 정책, SBOM과 배포 산출물의 출처 증명(SLSA)을 확인하세요.',
    'IaC · K8s · SBOM · SLSA', 'Node 잠금 파일, 컨테이너 이미지 다이제스트와 YAML의 특권 설정을 확인합니다.'],
  ['변경분 리뷰·CI 게이트', '변경 승인과 차단', 'Alibaba Open Code Review · /security-review · zizmor · agentic-actions-auditor',
    '변경분 검토 기록과 필수 검사가 실패할 때 병합이 차단되는지 확인하세요.',
    'PR · diff마다 상시', 'GitHub Actions 설정에서 write-all 권한과 버전이 고정되지 않은 외부 액션을 찾습니다. 병합을 직접 차단하지 않습니다.'],
  ['재검증·트리아지', '오탐 근거와 재점검', 'fp-check · 별도 세션 반증 · SARIF',
    '수정 전후의 검사 범위를 대조하고 오탐 근거와 독립 검토 결과를 기록하세요.',
    '오탐 제거 · 재스캔', '같은 출처의 결과를 비교해 신규, 재검출, 미검출, 재발견을 구분합니다. 빠진 파일이나 도구의 미해결 항목은 미점검으로 남습니다. 미검출은 해결 판정이 아닙니다.']
];
