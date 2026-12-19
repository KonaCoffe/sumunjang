// 아주 작은 i18n: 평면 키 사전 + {name} 치환. 한국어는 기본으로 함께 묶고,
// 다른 언어는 처음 고를 때 불러온다(첫 로딩 크기를 줄이려고).
import ko from './ko.json';

export type Locale = 'ko' | 'en';
export type Dict = Record<string, string>;
type Loader = () => Promise<Dict>;

const state = $state<{ locale: Locale; dict: Dict }>({ locale: 'ko', dict: { ...ko } });
const extra: Record<Locale, Dict[]> = { ko: [], en: [] };
const loaders: Record<Locale, Loader[]> = { ko: [], en: [async () => (await import('./en.json')).default] };

/** 앱이 자기 문자열을 더한다. `ko`는 바로, 다른 언어는 지연 로더로. */
export function registerMessages(locale: Locale, dict: Dict | Loader): void {
  if (typeof dict === 'function') loaders[locale].push(dict);
  else {
    extra[locale].push(dict);
    if (state.locale === locale) state.dict = { ...state.dict, ...dict };
  }
}

export async function setLocale(locale: Locale): Promise<void> {
  const parts = await Promise.all(loaders[locale].map((l) => l()));
  const base = locale === 'ko' ? (ko as Dict) : {};
  state.dict = Object.assign({}, base, ...extra[locale], ...parts);
  state.locale = locale;
  if (typeof document !== 'undefined') document.documentElement.lang = locale;
}

export function locale(): Locale {
  return state.locale;
}

/** 번역. 키가 없으면 키를 그대로 보여 준다(누락이 화면에서 바로 드러나게). */
export function t(key: string, params?: Record<string, string | number>): string {
  const s = state.dict[key] ?? key;
  if (!params) return s;
  return s.replace(/\{(\w+)\}/g, (m, k: string) => (k in params ? String(params[k]) : m));
}

export function detectLocale(): Locale {
  const nav = typeof navigator !== 'undefined' ? navigator.language : 'ko';
  return nav.toLowerCase().startsWith('ko') ? 'ko' : 'en';
}

const rtf = new Map<string, Intl.RelativeTimeFormat>();
/** 상대 시간("3분 전"). 절대 시각은 absTime으로 title에 넣는다. */
export function relTime(unixSec: number | null | undefined, now = Date.now() / 1000): string {
  if (unixSec === null || unixSec === undefined) return '—';
  const d = Math.round(unixSec - now);
  const a = Math.abs(d);
  const l = state.locale;
  let f = rtf.get(l);
  if (!f) { f = new Intl.RelativeTimeFormat(l, { numeric: 'auto' }); rtf.set(l, f); }
  if (a < 10) return t('time.now');
  if (a < 60) return f.format(d, 'second');
  if (a < 3600) return f.format(Math.round(d / 60), 'minute');
  if (a < 86400) return f.format(Math.round(d / 3600), 'hour');
  return f.format(Math.round(d / 86400), 'day');
}

export function absTime(unixSec: number | null | undefined): string {
  if (unixSec === null || unixSec === undefined) return '';
  return new Intl.DateTimeFormat(state.locale, { dateStyle: 'medium', timeStyle: 'medium' }).format(new Date(unixSec * 1000));
}

export function fmtNum(n: number, opts?: Intl.NumberFormatOptions): string {
  return new Intl.NumberFormat(state.locale, opts).format(n);
}
