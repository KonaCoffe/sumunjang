// text/event-stream 파서. EventSource는 Authorization 헤더를 못 실어서(토큰은 메모리에만 둔다)
// fetch 스트림을 직접 읽는다. 끊기면 지수적으로 간격을 늘려 다시 연결한다(frontend-design.md 6장).

export interface SseMessage { event: string; data: string; id: string | null }

/** 조각난 청크를 받아 완성된 메시지만 돌려주는 상태 기계. */
export class SseParser {
  private buf = '';
  private data: string[] = [];
  private event = '';
  private id: string | null = null;
  lastId: string | null = null;
  retry: number | null = null;

  push(chunk: string): SseMessage[] {
    this.buf += chunk;
    const out: SseMessage[] = [];
    let nl: number;
    while ((nl = this.buf.search(/\r\n|\r|\n/)) >= 0) {
      const line = this.buf.slice(0, nl);
      const sep = this.buf[nl] === '\r' && this.buf[nl + 1] === '\n' ? 2 : 1;
      this.buf = this.buf.slice(nl + sep);
      if (line === '') {
        if (this.data.length) {
          out.push({ event: this.event || 'message', data: this.data.join('\n'), id: this.id });
          if (this.id !== null) this.lastId = this.id;
        }
        this.data = []; this.event = ''; this.id = null;
        continue;
      }
      if (line.startsWith(':')) continue;
      const c = line.indexOf(':');
      const field = c < 0 ? line : line.slice(0, c);
      let value = c < 0 ? '' : line.slice(c + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'data') this.data.push(value);
      else if (field === 'event') this.event = value;
      else if (field === 'id') this.id = value;
      else if (field === 'retry' && /^\d+$/.test(value)) this.retry = Number(value);
    }
    return out;
  }
}

export function backoff(attempt: number, base = 1000, max = 30_000): number {
  const exp = Math.min(max, base * 2 ** attempt);
  return Math.round(exp / 2 + Math.random() * (exp / 2));
}

export interface SseOptions {
  url: string;
  headers: () => Promise<Record<string, string>>;
  onMessage: (m: SseMessage) => void;
  onState: (s: 'connecting' | 'open' | 'down') => void;
  /** 401이면 토큰을 새로 받아 다시 시도한다. false면 그만둔다. */
  onUnauthorized?: () => Promise<boolean>;
}

export function connectSse(o: SseOptions): () => void {
  let stopped = false;
  let attempt = 0;
  let ctrl: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const parser = new SseParser();

  const run = async () => {
    if (stopped) return;
    o.onState(attempt === 0 ? 'connecting' : 'down');
    ctrl = new AbortController();
    try {
      const h = await o.headers();
      if (parser.lastId) h['Last-Event-ID'] = parser.lastId;
      const res = await fetch(o.url, { headers: { Accept: 'text/event-stream', ...h }, signal: ctrl.signal, credentials: 'same-origin', cache: 'no-store' });
      if (res.status === 401 && o.onUnauthorized) {
        if (!(await o.onUnauthorized())) { o.onState('down'); return; }
        throw new Error('retry after refresh');
      }
      if (!res.ok || !res.body) throw new Error(`SSE ${res.status}`);
      attempt = 0;
      o.onState('open');
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        for (const m of parser.push(value)) o.onMessage(m);
      }
      throw new Error('stream closed');
    } catch {
      if (stopped) return;
      o.onState('down');
      const wait = parser.retry && attempt === 0 ? parser.retry : backoff(attempt);
      attempt++;
      timer = setTimeout(run, wait);
    }
  };
  run();
  return () => {
    stopped = true;
    clearTimeout(timer);
    ctrl?.abort();
  };
}
