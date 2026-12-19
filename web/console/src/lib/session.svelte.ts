// 로그인 상태(하나뿐인 로그인 화면). 사용자와 관리자는 같은 계정 테이블에 있고, 관리자는 역할이 있는 사용자다.
// 흐름: 아이디·비밀번호(사용자 로그인, HttpOnly 세션 쿠키) → (비밀번호 변경) → (2단계 인증 코드)
//   → 앱 SSO를 이어가는 중이면 앱으로 돌려보냄 / 관리자면 콘솔(ready) / 아니면 앱 내려받기(user).
// 콘솔 토큰은 API 객체의 메모리에만 있고, 여기에는 단계와 계정 정보만 둔다.
import { api, ApiFailure, type SessionLost } from './api';
import type { AdminAccount, LoginResponse, SignInRequest } from './api/types';

export type Stage = 'checking' | 'login' | 'password_change' | 'mfa' | 'redirecting' | 'user' | 'ready';

/** 앱 SSO(PKCE)를 이어갈 때 /sso/login → /login으로 넘어온 질의. */
export type OAuthParams = Pick<SignInRequest, 'client_id' | 'redirect_uri' | 'state' | 'code_challenge' | 'code_challenge_method' | 'nonce'>;

export const session = $state<{
  stage: Stage;
  admin: AdminAccount | null;
  /** 일반 사용자(앱 내려받기 화면)의 이름 */
  user: { username: string; name: string } | null;
  lost: SessionLost | null;
}>({ stage: 'checking', admin: null, user: null, lost: null });

/** 질의에 앱 SSO 인자가 있으면 꺼낸다(client_id가 없으면 없음). */
export function oauthParams(search: string): OAuthParams | null {
  const q = new URLSearchParams(search);
  const client_id = q.get('client_id');
  if (!client_id) return null;
  const out: OAuthParams = { client_id };
  for (const k of ['redirect_uri', 'state', 'code_challenge', 'code_challenge_method', 'nonce'] as const) {
    const v = q.get(k);
    if (v) out[k] = v;
  }
  return out;
}

/**
 * 로그인 뒤 돌아갈 같은 출처 경로(SAML 등이 `/sso/login?return_to=…`로 보낸다). 다른 출처·스킴은 받지 않는다.
 */
export function returnTo(search: string): string | null {
  const v = new URLSearchParams(search).get('return_to');
  if (!v || !v.startsWith('/') || v.startsWith('//') || v.startsWith('/\\') || /[\u0000-\u001f]/.test(v)) return null;
  return v;
}

function enterConsole(r: LoginResponse): void {
  session.admin = r.admin;
  session.user = null;
  session.lost = null;
  session.stage = 'ready';
}

/** 로그인 세션이 있으면 관리자는 콘솔, 아니면 내려받기 화면. 세션이 없으면 로그인 화면. */
export async function resume(fallbackUser?: { username: string; name: string }): Promise<void> {
  try {
    enterConsole(await api.consoleSession());
  } catch (e) {
    if (e instanceof ApiFailure && e.status === 403) {
      session.admin = null;
      session.user = fallbackUser ?? session.user ?? { username: '', name: '' };
      session.stage = 'user';
    } else {
      session.stage = 'login';
    }
  }
}

/**
 * 아이디·비밀번호(+코드)로 로그인한다. 비밀번호 만료면 'password_change', 2단계 인증이 필요하면 'mfa' 단계로 바꾸고
 * 끝낸다(오류를 던지지 않는다). 그 밖의 오류는 던진다.
 */
export async function signIn(req: SignInRequest, oauth: OAuthParams | null, ret: string | null = null): Promise<void> {
  try {
    const r = await api.signIn({ ...req, ...(oauth ?? {}) });
    const next = r.redirect ?? ret;
    if (next) {
      session.stage = 'redirecting';
      location.assign(next);
      return;
    }
    await resume({ username: r.username, name: r.name });
  } catch (e) {
    if (e instanceof ApiFailure && e.code === 'password_expired') { session.stage = 'password_change'; return; }
    if (e instanceof ApiFailure && e.code === 'mfa_required') { session.stage = 'mfa'; return; }
    throw e;
  }
}

export async function signOut(): Promise<void> {
  await api.signOut();
  session.stage = 'login';
  session.admin = null;
  session.user = null;
  session.lost = null;
}

/** 앱 시작 때 한 번: 남은 로그인 세션을 이어받고, 콘솔 토큰이 만료·401이면 로그인 화면으로 돌아간다. */
export function initSession(): void {
  api.onSessionLost((why) => {
    if (session.stage !== 'ready') return;
    session.stage = 'login';
    session.lost = why;
  });
  // 앱 SSO·SAML을 이어가는 중이면 로그인 화면에서 시작한다(서버가 이미 세션이 없음을 확인하고 보냈다).
  if (typeof location !== 'undefined' && (oauthParams(location.search) || returnTo(location.search))) {
    session.stage = 'login';
    return;
  }
  void resume();
}
