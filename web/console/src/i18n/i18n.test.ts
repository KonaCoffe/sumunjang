// @vitest-environment node
// 문자열 키 검사: ko와 en이 같은 키를 갖고, 소스에서 쓰는 고정 키가 모두 사전(콘솔 + ui-shared)에 있다.
import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
import ko from './ko.json';
import en from './en.json';
import sharedKo from '../../../ui-shared/src/i18n/ko.json';
import sharedEn from '../../../ui-shared/src/i18n/en.json';

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((f: string): string[] => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? files(p) : /\.(svelte|ts)$/.test(f) && !f.endsWith('.test.ts') ? [p] : [];
  });
}

describe('i18n', () => {
  it('ko와 en의 키가 같다', () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(ko).sort());
    expect(Object.keys(sharedEn).sort()).toEqual(Object.keys(sharedKo).sort());
  });
  it('소스의 고정 키가 모두 있다', () => {
    const all = { ...sharedKo, ...ko } as Record<string, string>;
    const missing: string[] = [];
    for (const f of [...files(join(here, '..')), ...files(join(here, '../../../ui-shared/src'))]) {
      for (const m of readFileSync(f, 'utf8').matchAll(/\bt\('([a-zA-Z0-9_.]+)'/g)) if (!(m[1] in all)) missing.push(`${f}: ${m[1]}`);
    }
    expect(missing).toEqual([]);
  });
});
