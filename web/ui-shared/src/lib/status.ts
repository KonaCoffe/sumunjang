export type BadgeKind = 'ok' | 'warn' | 'danger' | 'relay' | 'offline' | 'locked' | 'accent';

/** 색만으로 구분하지 않도록 모양 글리프를 함께 쓴다(frontend-design.md 4.4, 8장). */
export const SHAPE: Record<BadgeKind, string> = { ok: '●', warn: '▲', danger: '▲', relay: '◆', offline: '○', locked: '■', accent: '●' };
