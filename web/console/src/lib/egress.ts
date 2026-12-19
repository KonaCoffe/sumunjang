// 출구 규칙 화면용 즉시 분석(허용 범위). 겹침·덮임 같은 최종 판정은 서버(GET /directory/check, 미리보기 경고)가 한다.
import { parseCidr, within, type Cidr } from '@sumunjang/ui-shared';
import type { Change, EgressNode, EgressRule } from './api/types';

export interface OutOfRange { rule: EgressRule; prefix: string; node: string }

const cidr = (p: string): Cidr | null => { const r = parseCidr(p); return r.ok ? r.value : null; };
const fits = (c: Cidr, n: EgressNode) => n.allowed_prefixes.some((a) => { const ac = cidr(a); return !!ac && within(c, ac); });

/** 출구 노드의 allowed_prefixes를 벗어나는 접두사. 서버는 이런 규칙의 저장을 거부한다. */
export function findOutOfRange(rules: EgressRule[], nodes: EgressNode[]): OutOfRange[] {
  const out: OutOfRange[] = [];
  for (const r of rules) for (const p of r.match) {
    const c = cidr(p);
    if (!c) continue;
    for (const v of r.via) {
      const n = nodes.find((x) => x.id === v);
      if (n && !fits(c, n)) out.push({ rule: r, prefix: p, node: v });
    }
  }
  return out;
}

export function allowedFor(prefix: string, nodeIds: string[], nodes: EgressNode[]): string | null {
  const c = cidr(prefix);
  if (!c) return null;
  for (const v of nodeIds) {
    const n = nodes.find((x) => x.id === v);
    if (n && !fits(c, n)) return v;
  }
  return null;
}

/** 목록 순서대로 우선순위를 10, 20, 30…으로 다시 매긴다. */
export function renumber(rules: EgressRule[]): EgressRule[] {
  return rules.map((r, i) => ({ ...r, priority: (i + 1) * 10 }));
}

/** 저장본과 초안을 비교해 기준정보 변경 묶음을 만든다(바뀐 것만). */
export function ruleChanges(saved: EgressRule[], draft: EgressRule[]): Change[] {
  const out: Change[] = [];
  const norm = (r: EgressRule) => JSON.stringify({ ...r, on_failure: r.on_failure ?? 'block', enabled: r.enabled ?? true, description: r.description ?? '' });
  for (const r of draft) {
    const s = saved.find((x) => x.id === r.id);
    if (!s) out.push({ op: 'create', kind: 'egress_rule', data: r });
    else if (norm(s) !== norm(r)) out.push({ op: 'update', kind: 'egress_rule', data: r });
  }
  for (const s of saved) if (!draft.some((r) => r.id === s.id)) out.push({ op: 'delete', kind: 'egress_rule', id: s.id });
  return out;
}

/** 새 규칙 ID: r + 숫자, 기존 것과 겹치지 않게. */
export function newRuleId(rules: EgressRule[]): string {
  let n = rules.length + 1;
  while (rules.some((r) => r.id === `r${n * 10}`)) n++;
  return `r${n * 10}`;
}
