export async function scan(files) {
  if (files.length > 20000) throw new Error('파일 2만 개 이하의 하위 폴더를 선택하세요.');
  const folder = files[0]?.webkitRelativePath?.split('/')[0];
  const label = folder || files.map(f => f.name).sort().join(', ');
  const items = [];
  const paths = new Set(files.map(f => f.webkitRelativePath || f.name));
  if (paths.size !== files.length || label.length > 1024 || [...paths].some(p => p.length > 1024)) {
    throw new Error('이름이 중복되거나 너무 깁니다. 폴더 단위로 선택하세요.');
  }
  let bytes = 0;
  async function read(file) {
    bytes += file.size;
    if (file.size > 524288 || bytes > 16777216) throw new Error('설정 파일은 개당 512 KiB, 합계 16 MiB까지 검사합니다.');
    const text = new TextDecoder('utf-8', {fatal: true}).decode(await file.arrayBuffer());
    if (text.includes('\0')) throw new Error('바이너리 파일 대신 UTF-8 설정 파일을 선택하세요.');
    return text.split(/\r?\n/);
  }
  const locks = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];
  const policies = ['SECURITY.md', 'docs/SECURITY.md', '.github/SECURITY.md'];
  if (folder && !policies.some(p => paths.has(folder + '/' + p))) {
    items.push({stage: 3, level: 'note', rule: 'security-policy', tool: 'Security Tools', path: folder, line: 0,
      title: '보안 정책 문서 미확인', advice: '조직 공통 정책 또는 SECURITY.md의 신고 경로와 지원 범위를 확인하세요.'});
  }
  const covered = new Set(folder ? [folder] : []);
  let checked = 0;
  for (const file of files) {
    const path = file.webkitRelativePath || file.name;
    const flag = (stage, level, rule, title, advice, line = 0) =>
      items.push({stage, level, rule, title, advice, path, line, tool: 'Security Tools'});
    if (/(^|\/)(node_modules|\.git|\.venv|vendor|dist|build|__pycache__)\//.test(path)) continue;
    if (file.name === 'package.json') {
      const parts = path.split('/');
      parts.pop();
      const dirs = parts.map((_, i) => parts.slice(0, i + 1).join('/') + '/');
      if (!dirs.length) dirs.push('');
      if (!dirs.some(d => locks.some(lock => paths.has(d + lock)))) {
        flag(4, folder ? 'warning' : 'note', folder ? 'lock-missing' : 'lock-unknown',
          '의존성 잠금 파일 미확인', '상위 작업공간의 잠금 파일을 포함했는지 확인하고 배포에 쓰는 버전을 고정하세요.');
      }
    } else if (locks.includes(file.name) || file.name === 'SECURITY.md') {
      // 존재 여부만 확인하며 내용은 읽지 않는다.
    } else if (/\.(sh|bash|ps1|py|js|mjs|ts|rb)$/i.test(file.name) && (!folder || /(^|\/)scripts\//i.test(path))) {
      flag(1, 'note', 'script', '반입 스크립트 검토', '실행하지 않고 파일명만 확인했습니다. 배포처와 원본 해시, 필요한 동작을 검토하세요.');
    } else if (/^skill\.md$/i.test(file.name)) {
      const lines = await read(file);
      const end = lines.findIndex((s, i) => i > 0 && s.trimEnd() === '---');
      // shortcut: 일반적인 YAML 헤더만 읽는다. 정책 강제 전에는 정식 파서가 필요하다.
      const header = lines[0].trim() === '---' && end > 0 ? lines.slice(1, end) : [];
      const values = header.map(s => s.split('#')[0].trimEnd());
      if (!['name:', 'description:'].every(k => values.some(s => s.startsWith(k) && s.slice(k.length).trim()))) {
        flag(1, 'warning', 'skill-info', '스킬 설명 또는 이름 누락', 'SKILL.md 헤더의 name과 description을 확인하고 배포 원본과 대조하세요.');
      }
      const i = values.findIndex(s => s.startsWith('allowed-tools:'));
      let tools = i < 0 ? '' : values[i].slice(14);
      for (let j = i + 1; i >= 0 && j < values.length && /^(\s|-|$)/.test(values[j]); j++) tools += ' ' + values[j];
      if (!tools.replace(/[\s\[\]"',-]/g, '') || /^\s*(?:null|~)\s*$/i.test(tools)) {
        flag(2, 'warning', 'tools-missing', '도구 허용 목록 확인 필요', '실행 환경에서 필요한 도구만 허용했는지 확인하세요. 선언이 없어도 실제 권한은 환경마다 다릅니다.');
      } else if (tools.includes('*')) {
        flag(2, 'error', 'tools-wide', '도구 권한에 와일드카드 사용', 'allowed-tools 범위를 꼭 필요한 도구와 작업으로 좁히고 실행 환경에서도 제한하세요.', i + 2);
      }
    } else if (/^(?:Dockerfile|Containerfile)(?:\..*)?$/i.test(file.name) || /\.ya?ml$/i.test(file.name)) {
      const lines = (await read(file)).map(s => s.split('#')[0].trim());
      const check = (pattern, ...finding) => {
        const index = lines.findIndex(line => pattern.test(line));
        if (index >= 0) flag(...finding, index + 1);
      };
      if (!/\.ya?ml$/i.test(file.name)) {
        check(/^FROM\s+(?!scratch\b)(?!.*@sha256:[a-f\d]{64}(?:\s|$))/i,
          4, 'warning', 'image-pin', '기반 이미지 다이제스트 미확인', '외부 기반 이미지라면 검증한 SHA-256 다이제스트로 고정하세요.');
      } else {
        check(/^privileged:\s*true$/i, 4, 'error', 'privileged', '특권 컨테이너 설정', '특권 모드를 끄고 필요한 기능만 개별 허용하세요.');
        if (!folder || path.includes('/.github/workflows/')) {
          check(/^permissions:\s*["']?write-all["']?$/, 5, 'error', 'ci-write', '워크플로 쓰기 권한 과다', '기본 권한을 읽기로 줄이고 꼭 필요한 작업에서만 쓰기 권한을 부여하세요.');
          check(/^(?:-\s*)?uses:\s*["']?(?!["']|\.\/)(?!.*@(?:[a-f\d]{40}|sha256:[a-f\d]{64})["']?$)\S/i,
            5, 'warning', 'ci-pin', '외부 액션 버전 고정 필요', '태그 대신 검증한 전체 커밋 SHA를 사용하세요. 컨테이너는 다이제스트로 고정하세요.');
        }
      }
    } else continue;
    covered.add(path);
    checked++;
  }
  if (!checked) throw new Error('검사 가능한 파일이 없습니다. SKILL.md, YAML, Dockerfile 또는 프로젝트 폴더를 선택하세요.');
  return {source: 'local', label, checked, skipped: files.length - checked, items, covered};
}
