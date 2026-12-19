// API 고르기: 개발(mode=mock)에서는 mock, 실제 빌드에서는 HttpApi. 실제 빌드에는 mock 코드가 들어가지 않는다.
import type { ConsoleApi } from './api';
import { HttpApi } from './http';

// 개발 서버의 HMR이 이 모듈을 다시 실행해도 같은 인스턴스(mock 상태 포함)를 쓰도록 전역에 둔다.
const g = globalThis as { __sumunjangApi?: ConsoleApi };

export let api: ConsoleApi = g.__sumunjangApi as ConsoleApi;

export async function initApi(): Promise<ConsoleApi> {
  if (g.__sumunjangApi) return (api = g.__sumunjangApi);
  if (__MOCK__) {
    const { MockApi } = await import('./mock');
    api = new MockApi();
  } else {
    api = new HttpApi();
  }
  g.__sumunjangApi = api;
  return api;
}

export * from './api';
export type * from './types';
