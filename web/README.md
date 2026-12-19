# web

Svelte 5 + Vite, npm workspaces. 설계는 `docs/frontend-design.md`.

| 폴더 | 내용 |
|---|---|
| `ui-shared` | 디자인 토큰(`tokens.css`), 공용 컴포넌트, 아이콘 스프라이트, i18n(ko/en) |
| `console` | 관리자 웹 콘솔 SPA. 경로마다 따로 불러온다 |
| `app` | 클라이언트 앱(`apps/sumunjang-app`) 화면. `npm run dev -w app`은 브라우저용 가짜 백엔드로 띄운다 |
| `sso` | 사용자용 SSO 화면(React, 워크스페이스 밖). `cd sso && npm ci && npm run build`로 `crates/server/mesh-identity/src/sso_ui.html`을 만든다 |

## 명령 (`web/`에서)

```bash
npm ci
npm run dev       # 콘솔을 mock API로 띄운다(http://localhost:5173)
npm run check     # svelte-check(경고도 실패)
npm test          # vitest
npm run build     # console/dist + 첫 로드 크기 검사(150KB gzip 예산)
```

mock URL 옵션: `?devices=10000`(표 성능), `?sse=flaky`(실시간 연결 끊김), `?slow=1`(응답 지연), `?session=30`(30초 뒤 세션 만료).
mock 로그인은 아무 값이나 받는다. 아이디 `init`은 초기 비밀번호 변경, `mfa`는 2단계 인증 단계를 거친다.

## API

- `console/src/lib/api/types.ts`: 서버 API 타입. 근거 문서는 `docs/api/directory.md`(기준정보), `docs/api/console.md`(콘솔 전용·로그인 흐름)이다.
- `http.ts`가 실제 클라이언트(기본), `mock.ts`가 같은 인터페이스의 개발용 mock이다. mock은 `vite --mode mock`(`npm run dev`)에서만 번들에 들어간다.
- 관리자 로그인은 mesh-identity의 `/api/admin/login` → (초기 비밀번호 변경) → (MFA 입력·등록) 순서다. 받은 토큰은 `HttpApi` 객체의 메모리에만 두고, 만료 시각이나 401이면 버리고 로그인 화면으로 돌아간다. 새로 고치면 다시 로그인한다.
- 기준정보 저장은 항상 `POST /directory/changes/preview` → 확인 → `POST /directory/changes/apply`(미리보기의 `base_generation`을 `expected_generation`으로)다.
- 기기·세대 변화는 SSE(`GET /api/v1/console/events`) 하나로 받는다.

## 서버에 넣기

`crates/server/mesh-console`이 빌드할 때 `console/dist`를 brotli·gzip으로 압축해 바이너리에 넣는다.
dist가 없으면 안내 페이지가 들어가므로 Node 없이도 `cargo build`가 된다. 다른 위치는 `MESH_CONSOLE_DIST`로 준다.
