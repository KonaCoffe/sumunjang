// SSE 하나로 받는 실시간 상태(GET /api/v1/console/events). 화면은 필요한 이벤트만 구독한다.
import { api } from './api';
import type { LiveEvent, LiveState } from './api/types';

export const live = $state<{ state: LiveState; generation: number | null; devices: { total: number; online: number } | null }>({
  state: 'connecting',
  generation: null,
  devices: null,
});

type Handler = (e: LiveEvent) => void;
const handlers = new Set<Handler>();
let stop: (() => void) | null = null;

export function startLive(): void {
  if (stop) return;
  stop = api.subscribe(
    (e) => {
      if (e.type === 'ready') { live.generation = e.generation; live.devices = e.devices; }
      if (e.type === 'generation') live.generation = e.generation;
      if (e.type === 'devices') live.devices = { total: e.total, online: e.online };
      for (const h of handlers) h(e);
    },
    (s) => (live.state = s),
  );
}

export function stopLive(): void {
  stop?.();
  stop = null;
  live.state = 'connecting';
}

/** 컴포넌트에서 $effect 안에 부른다: 돌려준 함수가 정리 함수다. */
export function onLive<T extends LiveEvent['type']>(type: T, fn: (e: Extract<LiveEvent, { type: T }>) => void): () => void {
  const h: Handler = (e) => { if (e.type === type) fn(e as Extract<LiveEvent, { type: T }>); };
  handlers.add(h);
  return () => handlers.delete(h);
}
