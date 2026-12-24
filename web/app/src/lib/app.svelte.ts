// 앱 전역 상태: 앱 정보(설정·로그인), agent 상태, 현재 화면.
import { setLocale } from '@sumunjang/ui-shared';
import { api } from './api';
import { ownerMismatch } from './logic';
import type { AppInfo, ServiceAction, Settings, StatusEvent, Theme } from './types';

export type View = 'home' | 'service' | 'remote' | 'network' | 'settings';

/** `accountGen`은 앱이 계정(개인 연결 목록)을 다시 정할 때마다 늘어난다. 이름이 같아도 목록을 다시 읽게 한다. */
export const app = $state<{ info: AppInfo | null; status: StatusEvent | null; view: View; accountGen: number }>({
  info: null,
  status: null,
  view: 'home',
  accountGen: 0,
});

/** 시작 때 읽지 못한 로그인 정보를 앱이 뒤늦게 읽으면(키체인 확인 창을 허용한 뒤) 정보와 목록을 다시 읽는다. */
export async function watchAccount(): Promise<void> {
  await api.onAccountChanged(() => {
    void reloadInfo()
      .catch(() => undefined)
      .finally(() => app.accountGen++);
  });
}

/** 화면 배치(이 기기 화면 설정이라 localStorage에 둔다): 왼쪽 메뉴 접기, 원격접속 연결 목록 숨기기. */
const LAYOUT_KEY = 'sumunjang.layout';
function loadLayout(): { navCollapsed: boolean; connsHidden: boolean } {
  try {
    const v = JSON.parse(localStorage.getItem(LAYOUT_KEY) ?? '{}');
    return { navCollapsed: !!v.navCollapsed, connsHidden: !!v.connsHidden };
  } catch {
    return { navCollapsed: false, connsHidden: false };
  }
}
export const layout = $state(loadLayout());
export function saveLayout(): void {
  try {
    localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout));
  } catch {
    /* 저장하지 못해도 이번 실행에는 적용된다 */
  }
}

/** 처음 본 오류와 그때(Unix 초). 발생 시각을 알려 주지 않는 예전 agent의 오류에 대신 쓴다. */
const seenErrors = new Map<string, number>();
export function errorSince(text: string, now = Date.now() / 1000): number {
  let at = seenErrors.get(text);
  if (at === undefined) {
    at = Math.floor(now);
    seenErrors.set(text, at);
  }
  return at;
}

/** 사용자가 X로 닫은 오류 경고(`errorKey`). 같은 오류가 다시 나면 열쇠가 달라져 다시 보인다. */
const DISMISSED_KEY = 'sumunjang.dismissedError';
export const dismissed = $state({ error: (() => { try { return localStorage.getItem(DISMISSED_KEY) ?? ''; } catch { return ''; } })() });
export function dismissError(key: string): void {
  dismissed.error = key;
  try {
    localStorage.setItem(DISMISSED_KEY, key);
  } catch {
    /* 저장하지 못해도 이번 실행에는 닫혀 있다 */
  }
}

export function applyTheme(theme: Theme): void {
  const el = document.documentElement;
  if (theme === 'auto') el.removeAttribute('data-theme');
  else el.setAttribute('data-theme', theme);
}

export async function applySettings(s: Settings): Promise<void> {
  applyTheme(s.theme);
  await setLocale(s.locale);
}

export async function reloadInfo(): Promise<AppInfo> {
  const info = await api.appInfo();
  app.info = info;
  await applySettings(info.settings);
  return info;
}

let unlisten: (() => void) | null = null;
let installAsked = false;

/**
 * 앱을 켰을 때 서비스(agent)에 닿지 못하면, 이 앱이 설치할 수 있는 경우 관리자 승인 창을 한 번 띄운다.
 * 취소하면 이번 실행에서는 다시 묻지 않는다(홈의 버튼으로 다시 할 수 있다).
 */
export async function ensureAgent(): Promise<void> {
  if (installAsked || !app.info?.service.installable) return;
  const now = await api.agentStatus().catch((e) => ({ ok: false, data: null, error: String(e) }) as StatusEvent);
  app.status = now;
  if (now.ok) return;
  installAsked = true;
  await installAgent();
}

/** 서비스를 설치·시작한다. 실패·취소는 화면에 남기고 다시 던지지 않는다. */
export async function installAgent(): Promise<{ ok: boolean; error?: string }> {
  try {
    app.status = await api.agentInstall();
    await reloadInfo();
    return { ok: true };
  } catch (e) {
    return { ok: false, error: String(e) };
  }
}

/** 서비스를 제어한다(시작·중지·재시작·자동 시작·제거). 실패·취소는 돌려주고 다시 던지지 않는다. */
export async function serviceAction(action: ServiceAction): Promise<{ ok: boolean; error?: string }> {
  try {
    app.status = await api.agentService(action);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: String(e) };
  } finally {
    await reloadInfo().catch(() => undefined);
  }
}

/** agent 상태: 처음 한 번 묻고, 이후는 Rust가 5초마다 보내는 agent-status 이벤트로 받는다. */
export async function watchStatus(): Promise<void> {
  unlisten?.();
  unlisten = await api.onStatus((ev) => (app.status = ev));
  app.status = await api.agentStatus().catch((e) => ({ ok: false, data: null, error: String(e) }));
}

/** 이 기기를 지금 앱에 로그인한 계정으로 다시 등록한다. */
export async function registerToAccount(): Promise<void> {
  const info = app.info!;
  await api.registerDevice(info.settings.device_name || info.device_name_suggestion);
  await reloadInfo();
  app.status = await api.agentStatus();
}

/** 다시 로그인한다. 다른 계정으로 로그인했으면 기기도 그 계정으로 옮긴다. */
export async function signInAgain(): Promise<void> {
  await api.ssoLogin();
  await reloadInfo();
  app.status = await api.agentStatus();
  if (ownerMismatch(app.info, app.status)) await registerToAccount();
}
