// 그룹 조건식(docs/design.md 3.2): ==, !=, in, and, or, not, 괄호, 날짜 비교(<, <=, >, >=).
// 서버(mesh-directory)가 최종 판단한다. 여기서는 입력하는 동안 문법 오류 위치를 바로 보여 주고,
// 개발용 mock이 소속 미리보기를 계산하는 데 쓴다.
//
// 문법
//   expr    := or
//   or      := and ("or" and)*
//   and     := not ("and" not)*
//   not     := "not" not | atom
//   atom    := "(" expr ")" | cmp
//   cmp     := value ("==" | "!=" | "<" | "<=" | ">" | ">=") value
//            | value "in" value          (오른쪽은 목록 속성)
//   value   := 문자열("...") | 숫자 | 속성 이름 | today

export type Attrs = Record<string, string | number | boolean | string[] | null | undefined>;

export type Node =
  | { t: 'or' | 'and'; a: Node; b: Node }
  | { t: 'not'; a: Node }
  | { t: 'cmp'; op: CmpOp; l: Value; r: Value; pos: number; end: number };

export type CmpOp = '==' | '!=' | '<' | '<=' | '>' | '>=' | 'in';
export type Value =
  | { k: 'str'; v: string; pos: number; end: number }
  | { k: 'num'; v: number; pos: number; end: number }
  | { k: 'attr'; v: string; pos: number; end: number }
  | { k: 'today'; pos: number; end: number };

/** 오류 위치는 입력 문자열의 [pos, end) 구간. code는 i18n 키(expr.err.*)에 대응한다. */
export interface ExprError {
  code: 'empty' | 'unterminated' | 'unexpected' | 'expected_value' | 'expected_op' | 'expected_rparen' | 'unknown_attr' | 'trailing';
  pos: number;
  end: number;
  detail?: string;
}

/** 서버가 돌려주는 오류처럼 code가 넓은 문자열일 수 있는 형태(콘솔 API의 ExprIssue). */
export type ExprIssueLike = Omit<ExprError, 'code'> & { code: string };

export type ParseResult = { ok: true; ast: Node; attrs: string[] } | { ok: false; error: ExprError };

type Tok = { k: 'str' | 'num' | 'ident' | 'op' | 'lp' | 'rp' | 'eof'; v: string; pos: number; end: number };

class Fail {
  constructor(public e: ExprError) {}
}

function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    const start = i;
    if (c === '"') {
      i++;
      let v = '';
      while (i < src.length && src[i] !== '"') {
        if (src[i] === '\\' && i + 1 < src.length) { v += src[i + 1]; i += 2; continue; }
        v += src[i++];
      }
      if (i >= src.length) throw new Fail({ code: 'unterminated', pos: start, end: src.length });
      i++;
      out.push({ k: 'str', v, pos: start, end: i });
    } else if (c === '(' || c === ')') {
      out.push({ k: c === '(' ? 'lp' : 'rp', v: c, pos: i, end: ++i });
    } else if ('=!<>'.includes(c)) {
      const two = src.slice(i, i + 2);
      if (two === '==' || two === '!=' || two === '<=' || two === '>=') { i += 2; out.push({ k: 'op', v: two, pos: start, end: i }); }
      else if (c === '<' || c === '>') { i++; out.push({ k: 'op', v: c, pos: start, end: i }); }
      else throw new Fail({ code: 'unexpected', pos: start, end: start + 1, detail: c });
    } else if (/[0-9]/.test(c)) {
      while (i < src.length && /[0-9.]/.test(src[i])) i++;
      out.push({ k: 'num', v: src.slice(start, i), pos: start, end: i });
    } else if (/[A-Za-z_]/.test(c)) {
      while (i < src.length && /[A-Za-z0-9_.-]/.test(src[i])) i++;
      out.push({ k: 'ident', v: src.slice(start, i), pos: start, end: i });
    } else {
      throw new Fail({ code: 'unexpected', pos: start, end: start + 1, detail: c });
    }
  }
  out.push({ k: 'eof', v: '', pos: src.length, end: src.length });
  return out;
}

const KEYWORDS = new Set(['and', 'or', 'not', 'in']);

/** knownAttrs를 주면 모르는 속성 이름을 오류로 알린다. */
export function parseExpr(src: string, knownAttrs?: readonly string[]): ParseResult {
  if (!src.trim()) return { ok: false, error: { code: 'empty', pos: 0, end: 0 } };
  try {
    const toks = lex(src);
    let p = 0;
    const used = new Set<string>();
    const peek = () => toks[p];
    const isKw = (kw: string) => peek().k === 'ident' && peek().v === kw;

    const value = (): Value => {
      const t = peek();
      if (t.k === 'str') { p++; return { k: 'str', v: t.v, pos: t.pos, end: t.end }; }
      if (t.k === 'num') { p++; return { k: 'num', v: Number(t.v), pos: t.pos, end: t.end }; }
      if (t.k === 'ident' && !KEYWORDS.has(t.v)) {
        p++;
        if (t.v === 'today') return { k: 'today', pos: t.pos, end: t.end };
        if (knownAttrs && !knownAttrs.includes(t.v)) throw new Fail({ code: 'unknown_attr', pos: t.pos, end: t.end, detail: t.v });
        used.add(t.v);
        return { k: 'attr', v: t.v, pos: t.pos, end: t.end };
      }
      throw new Fail({ code: 'expected_value', pos: t.pos, end: Math.max(t.end, t.pos + 1) });
    };

    const cmp = (): Node => {
      const l = value();
      const t = peek();
      let op: CmpOp;
      if (t.k === 'op') op = t.v as CmpOp;
      else if (t.k === 'ident' && t.v === 'in') op = 'in';
      else throw new Fail({ code: 'expected_op', pos: t.pos, end: Math.max(t.end, t.pos + 1) });
      p++;
      const r = value();
      return { t: 'cmp', op, l, r, pos: l.pos, end: r.end };
    };

    const atom = (): Node => {
      if (peek().k === 'lp') {
        const open = peek();
        p++;
        const e = or();
        if (peek().k !== 'rp') throw new Fail({ code: 'expected_rparen', pos: open.pos, end: open.end });
        p++;
        return e;
      }
      return cmp();
    };
    const not = (): Node => {
      if (isKw('not')) { p++; return { t: 'not', a: not() }; }
      return atom();
    };
    const and = (): Node => {
      let a = not();
      while (isKw('and')) { p++; a = { t: 'and', a, b: not() }; }
      return a;
    };
    const or = (): Node => {
      let a = and();
      while (isKw('or')) { p++; a = { t: 'or', a, b: and() }; }
      return a;
    };

    const ast = or();
    const rest = peek();
    if (rest.k !== 'eof') throw new Fail({ code: 'trailing', pos: rest.pos, end: src.length });
    return { ok: true, ast, attrs: [...used] };
  } catch (e) {
    if (e instanceof Fail) return { ok: false, error: e.e };
    throw e;
  }
}

function resolve(v: Value, attrs: Attrs, today: string): unknown {
  switch (v.k) {
    case 'str': return v.v;
    case 'num': return v.v;
    case 'today': return today;
    case 'attr': return attrs[v.v];
  }
}

/** 값이 없는 속성과의 비교는 거짓이다(기본 거부: 모르면 소속시키지 않는다). */
export function evaluate(ast: Node, attrs: Attrs, today = new Date().toISOString().slice(0, 10)): boolean {
  switch (ast.t) {
    case 'or': return evaluate(ast.a, attrs, today) || evaluate(ast.b, attrs, today);
    case 'and': return evaluate(ast.a, attrs, today) && evaluate(ast.b, attrs, today);
    case 'not': return !evaluate(ast.a, attrs, today);
    case 'cmp': {
      const l = resolve(ast.l, attrs, today);
      const r = resolve(ast.r, attrs, today);
      if (l === undefined || l === null || r === undefined || r === null) return false;
      switch (ast.op) {
        case 'in': return Array.isArray(r) ? r.includes(String(l)) : String(r) === String(l);
        case '==': return String(l) === String(r);
        case '!=': return String(l) !== String(r);
        default: {
          // 날짜(YYYY-MM-DD…)와 숫자만 크기 비교한다. 날짜는 ISO 문자열이라 사전순이 곧 시간순이다.
          const cmp = typeof l === 'number' && typeof r === 'number' ? l - r : String(l) < String(r) ? -1 : String(l) > String(r) ? 1 : 0;
          return ast.op === '<' ? cmp < 0 : ast.op === '<=' ? cmp <= 0 : ast.op === '>' ? cmp > 0 : cmp >= 0;
        }
      }
    }
  }
}
