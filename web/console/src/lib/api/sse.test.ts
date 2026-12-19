import { describe, expect, it } from 'vitest';
import { backoff, SseParser } from './sse';

describe('SseParser', () => {
  it('조각난 청크를 이어 메시지를 만든다', () => {
    const p = new SseParser();
    expect(p.push('event: dev')).toEqual([]);
    expect(p.push('ice\ndata: {"a":')).toEqual([]);
    const out = p.push('1}\nid: 7\n\n: keepalive\n\ndata: x\r\ndata: y\r\n\r\n');
    expect(out).toEqual([
      { event: 'device', data: '{"a":1}', id: '7' },
      { event: 'message', data: 'x\ny', id: null },
    ]);
    expect(p.lastId).toBe('7');
  });
  it('retry 필드를 읽는다', () => {
    const p = new SseParser();
    p.push('retry: 5000\n\n');
    expect(p.retry).toBe(5000);
  });
});

describe('backoff', () => {
  it('지수적으로 늘고 최대값에서 멈춘다', () => {
    for (let a = 0; a < 10; a++) {
      const v = backoff(a);
      const exp = Math.min(30_000, 1000 * 2 ** a);
      expect(v).toBeGreaterThanOrEqual(exp / 2);
      expect(v).toBeLessThanOrEqual(exp);
    }
  });
});
