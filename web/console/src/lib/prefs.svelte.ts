// 화면 설정(테마, 언어). 브라우저에만 저장한다(서버 설정이 아니다).
import { detectLocale, setLocale, type Locale } from '@sumunjang/ui-shared';

export type Theme = 'auto' | 'light' | 'dark';
const KEY = 'sumunjang-console-prefs';

function read(): { theme: Theme; locale: Locale | null } {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? '{}');
    return { theme: ['light', 'dark'].includes(v.theme) ? v.theme : 'auto', locale: v.locale === 'en' || v.locale === 'ko' ? v.locale : null };
  } catch {
    return { theme: 'auto', locale: null };
  }
}

export const prefs = $state(read());

function save() {
  try { localStorage.setItem(KEY, JSON.stringify(prefs)); } catch { /* 저장 못 해도 동작한다 */ }
}

export function applyTheme(theme: Theme = prefs.theme): void {
  prefs.theme = theme;
  const el = document.documentElement;
  if (theme === 'auto') el.removeAttribute('data-theme');
  else el.setAttribute('data-theme', theme);
  save();
}

export async function applyLocale(l: Locale | null = prefs.locale): Promise<void> {
  prefs.locale = l;
  await setLocale(l ?? detectLocale());
  save();
}

/** 표시용 단축키 이름(웹 콘솔은 OS 차이 없이 표시만 바꾼다, frontend-design.md 7장). */
export const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
