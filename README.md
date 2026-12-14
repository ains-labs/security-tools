# AINS Security Tools · 보안 점검실

**[브라우저에서 점검하기](https://ains-labs.github.io/security-tools/)** · **[6단계 파이프라인 지도](https://ains-labs.github.io/security-tools/pipeline.html)** · [원본 그림](./security-tools-pipeline.png)

AI 스킬이나 프로젝트의 설정을 확인하고, 외부 도구의 SARIF 결과와 함께 조치를 관리하는 정적 웹앱입니다. 설치, 로그인, API 키가 필요 없습니다.

## 사용 순서

1. 첫 화면의 `demo-agent`는 예시입니다. **폴더 점검**으로 프로젝트 하나를 선택하거나 **파일 점검**으로 `SKILL.md` 등을 고르세요. 첫 입력은 예시를 대체합니다. 폴더 선택을 지원하지 않는 브라우저에서는 파일을 사용하세요.
2. 같은 프로젝트에서 따로 생성한 **SARIF 추가**로 결과를 합칩니다. 파일 이름별로 별도 출처로 취급하므로 도구와 분석 범위마다 구별되는 이름을 쓰세요. 같은 이름으로 다시 가져오면 해당 출처만 비교합니다.
3. 단계나 항목을 선택해 위치와 권고를 봅니다. 담당자, 조치 상태, 메모를 기록하세요. 오탐 처리와 **직접 확인** 완료에는 근거가 필요합니다. 상단 검토 필요 수는 전체 프로젝트에서 오탐과 이번 미검출을 뺀 수입니다. 6단계는 전체 결과를 다시 검토하는 곳입니다.
4. 수정 후 **같은 폴더나 같은 파일 구성**을 다시 선택하세요. 브라우저는 전체 경로를 제공하지 않으므로 같은 이름의 다른 프로젝트는 먼저 **새 점검**으로 분리하세요. 재검증 대기 중 재검출되거나 사라졌던 항목이 돌아오면 미조치로 표시합니다. 입력을 갱신하면 직접 확인한 근거는 남기고 확인 상태만 초기화합니다.
5. 새로고침 전에 **보고서 저장**으로 비공개 JSON을 내려받고, 다시 작업할 때 **보고서 열기**로 복원하세요. 재점검 전에 이전 보고서도 따로 보관하면 시점별 비교에 도움이 됩니다. 예시에서는 저장할 수 없습니다.

## [SARIF 예시 내려받기](https://ains-labs.github.io/security-tools/pipeline.html#sarif)

지도에서 각 단계를 펼치면 점검실에서 확인하는 내용과 사람이 검토할 근거를 나란히 볼 수 있습니다. [예시 파일 4개](./docs/examples)는 실제 스캔에서 추출하지 않은 실습용 SARIF 2.1.0입니다. 규칙 ID와 메시지는 가상입니다. 내려받아 직접 가져온 파일은 일반 보고서처럼 처리되니 실습용 탭을 따로 여세요.

1. **SARIF 추가**로 [스킬 반입](./docs/examples/demo-skill.sarif), [전체 감사](./docs/examples/demo-audit.sarif), [인프라·CI 1회차](./docs/examples/before/demo-release.sarif)를 함께 열면 3개 출처, 4건이 표시됩니다.
2. [인프라·CI 2회차](./docs/examples/after/demo-release.sarif)는 다른 폴더에 1회차와 **동일한 이름** `demo-release.sarif`로 저장합니다. 브라우저가 붙인 `(1)`을 제거하세요. 이 파일만 추가하면 Trivy·zizmor 결과에서 재검출, 미검출, 신규가 각 1건씩 표시됩니다. 나머지 두 출처는 그대로입니다.

## 무엇을 확인하나요?

| 단계 | 브라우저에서 하는 일 | 별도로 검토할 근거 또는 도구 예시 |
|---|---|---|
| 반입 검증 | `SKILL.md` 이름·설명, `scripts/` 아래 스크립트 목록 | 출처·해시, [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner), SkillSpector |
| 런타임 격리 | `allowed-tools` 누락·와일드카드 검토 | 실제 샌드박스, 최소 권한, 네트워크 정책 |
| 전체 감사 | 폴더의 `SECURITY.md` 유무, 일반 SARIF 읽기 | 전체 감사 일자·범위, [Trail of Bits](https://github.com/trailofbits/skills), Cloudflare |
| 인프라·공급망 | Node 잠금 파일, 컨테이너 이미지 고정, YAML 특권 설정 | [Checkov](https://github.com/bridgecrewio/checkov), [kube-bench](https://github.com/aquasecurity/kube-bench), [Trivy](https://github.com/aquasecurity/trivy), SBOM·SLSA |
| 변경분 리뷰·CI 게이트 | GitHub Actions의 `write-all` 및 고정되지 않은 `uses` | [zizmor](https://github.com/zizmorcore/zizmor), PR 승인, 필수 검사와 차단 정책 |
| 재검증·트리아지 | 출처별 재검출·미검출·재발견 구분, 오탐 근거 관리 | 독립 검토, 동일 범위 재점검 |

외부 도구 및 스킬을 설치하거나 실행하지 않습니다. 위 도구들이 모두 SARIF를 제공하는 것은 아닙니다. 도구 이름으로 단계를 분류하며 알 수 없는 도구는 전체 감사에 표시합니다. 로컬 검사는 일반적인 표기의 일부 규칙을 파일별 첫 위치로 묶어 표시합니다. 정식 YAML 해석기나 코드 전수 분석, 실제 격리 또는 CI 차단을 대신하지 않습니다. **미검출은 안전 판정이 아닙니다.**

## 경계와 한도

- 입력한 코드를 실행하지 않습니다. 내용은 UTF-8 스킬 문서, Dockerfile·Containerfile, YAML만 읽고, 그 밖의 지원 대상은 이름으로 확인합니다. `.git`, `node_modules`, `.venv`, `vendor`, `dist`, `build`, `__pycache__`와 지원하지 않는 파일은 제외합니다. 개별 파일 선택 시 상위 폴더를 볼 수 없습니다.
- 한 번에 2만 파일 이하, 읽는 설정 파일은 개당 512 KiB, 합계 16 MiB 이하입니다. 외부 파일은 `tool.driver.name`과 인라인 `results`가 있는 SARIF 2.1.0 JSON(개당 10 MiB, 한 번에 총 20 MiB)이 필요합니다. 각 결과의 첫 위치와 메시지를 사용합니다. 파일명·도구·규칙·위치·메시지가 일치하는 항목은 병합합니다. 줄이나 문구가 바뀌면 다른 항목이 될 수 있습니다. 프로젝트당 최대 50개 출처, 이전 미검출을 포함해 1,000건까지 보관합니다.
- GitHub Pages는 앱 파일만 제공합니다. 앱은 선택한 파일과 결과를 업로드하거나 브라우저 저장소에 자동 저장하지 않습니다. **보고서에는 파일 경로, 외부 메시지, 담당자, 메모가 평문으로 들어갑니다.** 비밀값을 입력하거나 보고서를 공개 저장소·이슈에 올리지 마세요. 민감한 프로젝트는 검토한 리비전을 로컬에서 사용하세요.

## 로컬 실행과 검증

저장소 루트에서 실행합니다. 빌드나 패키지 설치가 필요 없습니다.

```sh
node --test                       # Node.js 18 이상
python3 -m http.server 8000 --bind 127.0.0.1 --directory docs
```

`http://127.0.0.1:8000/`에서 확인합니다. Pages의 게시 대상은 `main` 브랜치의 `/docs`입니다.
