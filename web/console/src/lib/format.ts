import { t } from '@sumunjang/ui-shared';
import type { AccessTarget, OnFailure, Os, Selector } from './api/types';

export const osLabel = (os: Os): string => ({ macos: 'macOS', windows: 'Windows', linux: 'Linux', other: t('os.other') })[os];

export const failLabel = (f: OnFailure | undefined): string => t(`onFailure.${f ?? 'block'}`);

/** "100.64.0.12/32" → "100.64.0.12" */
export const host = (p: string): string => p.replace(/\/(32|128)$/, '');

/** 규칙의 "누가"를 짧은 글로 */
export function selectorLabel(s: Selector, names: Record<string, string> = {}): string {
  switch (s.kind) {
    case 'all': return t('sel.all');
    case 'group': return t('sel.group', { id: s.id });
    case 'tag': return t('sel.tag', { tag: s.tag });
    case 'device': return t('sel.device', { name: names[s.id] ?? s.id });
    case 'user': return t('sel.user', { sub: s.sub });
  }
}

/** 접근 규칙의 "어디로"를 짧은 글로 */
export function targetLabel(x: AccessTarget, names: Record<string, string> = {}): string {
  switch (x.kind) {
    case 'service': return t('sel.service', { id: names[`svc:${x.id}`] ?? x.id });
    case 'subnet': return t('sel.subnet', { id: x.id });
    case 'site': return t('sel.site', { id: x.id });
    default: return selectorLabel(x, names);
  }
}

/** API 오류를 화면 문장으로(ApiFailure면 서버 문장을 그대로 쓴다. 서버 글은 한국어다). */
export function errText(e: unknown): string {
  if (e && typeof e === 'object' && 'message' in e && typeof (e as { message: unknown }).message === 'string') return (e as { message: string }).message;
  return String(e);
}

/** 감사 기록 한 줄: "그룹 dev 수정" */
export function auditText(a: { kind: string; entity_id: string; action: string }): string {
  return t('audit.text', { kind: t(`kind.${a.kind}`), id: a.entity_id, action: t(`change.action.${a.action}`) });
}
