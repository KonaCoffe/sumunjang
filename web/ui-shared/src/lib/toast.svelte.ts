// 토스트 대기열. 되돌리기(undo) 동작을 붙일 수 있다(frontend-design.md 6장: 삭제는 10초 동안 되돌릴 수 있다).
export type ToastKind = 'info' | 'ok' | 'warn' | 'danger';
export interface Toast {
  id: number;
  kind: ToastKind;
  message: string;
  action?: { label: string; run: () => void };
  /** 남은 시간을 보여 줄 때 쓰는 만료 시각(ms). */
  until: number;
}

let seq = 0;
const timers = new Map<number, ReturnType<typeof setTimeout>>();
export const toasts = $state<Toast[]>([]);

export function dismiss(id: number): void {
  const i = toasts.findIndex((x) => x.id === id);
  if (i >= 0) toasts.splice(i, 1);
  clearTimeout(timers.get(id));
  timers.delete(id);
}

export function toast(message: string, opts: { kind?: ToastKind; action?: Toast['action']; timeout?: number; onexpire?: () => void } = {}): number {
  const id = ++seq;
  const timeout = opts.timeout ?? (opts.action ? 10_000 : 5_000);
  toasts.push({ id, kind: opts.kind ?? 'info', message, action: opts.action, until: Date.now() + timeout });
  timers.set(id, setTimeout(() => { dismiss(id); opts.onexpire?.(); }, timeout));
  return id;
}

/** 되돌릴 수 있는 동작: timeout 뒤에 commit을 부르고, 그 전에 되돌리면 undo를 부른다. */
export function undoable(message: string, label: string, commit: () => void, undo: () => void, timeout = 10_000): number {
  let undone = false;
  const id = toast(message, {
    kind: 'info',
    timeout,
    action: { label, run: () => { undone = true; dismiss(id); undo(); } },
    onexpire: () => { if (!undone) commit(); },
  });
  return id;
}
