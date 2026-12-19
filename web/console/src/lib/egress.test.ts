import { describe, expect, it } from 'vitest';
import { findOutOfRange, newRuleId, renumber, ruleChanges } from './egress';
import type { EgressNode, EgressRule } from './api/types';

const rule = (id: string, priority: number, match: string[], via = ['gw']): EgressRule =>
  ({ id, priority, match, via, apply_to: [{ kind: 'all' }], on_failure: 'block', enabled: true, description: '' });
const node = (id: string, allowed: string[]): EgressNode => ({ id, device: `d-${id}`, nat: true, allowed_prefixes: allowed });

describe('findOutOfRange', () => {
  it('출구 노드 허용 범위 밖 접두사를 찾는다', () => {
    const nodes = [node('gw', ['203.0.113.0/24'])];
    expect(findOutOfRange([rule('a', 10, ['203.0.113.0/25'])], nodes)).toHaveLength(0);
    expect(findOutOfRange([rule('a', 10, ['203.0.0.0/16'])], nodes)).toEqual([expect.objectContaining({ prefix: '203.0.0.0/16', node: 'gw' })]);
  });
});

describe('ruleChanges', () => {
  it('만들기·고치기·지우기만 낸다', () => {
    const saved = [rule('a', 10, ['10.0.0.0/8']), rule('b', 20, ['10.1.0.0/16'])];
    const draft = [{ ...saved[1], priority: 10 }, rule('c', 20, ['10.2.0.0/16'])];
    expect(ruleChanges(saved, draft)).toEqual([
      { op: 'update', kind: 'egress_rule', data: draft[0] },
      { op: 'create', kind: 'egress_rule', data: draft[1] },
      { op: 'delete', kind: 'egress_rule', id: 'a' },
    ]);
  });
  it('기본값만 다른 것은 바뀐 것이 아니다', () => {
    const s = { id: 'a', priority: 10, match: ['10.0.0.0/8'], via: ['gw'], apply_to: [{ kind: 'all' as const }] };
    expect(ruleChanges([s], [{ ...s, on_failure: 'block', enabled: true, description: '' }])).toEqual([]);
  });
});

it('renumber와 newRuleId', () => {
  expect(renumber([rule('a', 30, []), rule('b', 5, [])]).map((r) => r.priority)).toEqual([10, 20]);
  expect(newRuleId([rule('r10', 10, []), rule('r20', 20, [])])).toBe('r30');
});
