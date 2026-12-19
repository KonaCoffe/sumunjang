#!/usr/bin/env python3
"""clippy 경고 수를 기준선과 비교한다.

`cargo clippy --message-format=json` 출력을 표준 입력으로 받아 경고를 세고,
`ci/clippy-baseline.json`의 값보다 많으면 실패(종료 코드 1)한다.
적으면 성공하되 기준선을 낮추라고 알린다.

같은 경고가 lib와 test 대상에서 두 번 나오므로 (lint, 파일, 줄, 칸, 글)로 중복을 없앤다.
build.rs의 `cargo:warning`과 "N warnings emitted" 같은 요약은 세지 않는다.

사용:
  cargo clippy --workspace --all-targets --message-format=json \
    | python3 ci/clippy_gate.py --baseline ci/clippy-baseline.json --key root --os linux
  # 기준선 없이 세기만: --count-only
"""

import argparse
import collections
import json
import sys


def collect(stream):
    seen = {}
    for line in stream:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-message":
            continue
        m = msg.get("message") or {}
        if m.get("level") != "warning":
            continue
        spans = m.get("spans") or []
        primary = next((s for s in spans if s.get("is_primary")), None)
        if primary is None:
            # 요약("N warnings emitted")에는 위치가 없다.
            continue
        code = (m.get("code") or {}).get("code") or "-"
        key = (code, primary.get("file_name"), primary.get("line_start"), primary.get("column_start"), m.get("message"))
        seen.setdefault(key, m.get("rendered") or m.get("message") or "")
    return seen


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--baseline", default="ci/clippy-baseline.json")
    p.add_argument("--key", help="기준선 파일의 워크스페이스 이름(root, term)")
    p.add_argument("--os", help="기준선 파일의 OS 이름(linux, macos)")
    p.add_argument("--count-only", action="store_true", help="세기만 하고 비교하지 않는다")
    args = p.parse_args()

    warnings = collect(sys.stdin)
    count = len(warnings)
    by_lint = collections.Counter(k[0] for k in warnings)

    print(f"clippy 경고 {count}개")
    for lint, n in by_lint.most_common():
        print(f"  {n:4d}  {lint}")

    if args.count_only:
        return 0
    if not args.key or not args.os:
        print("--key와 --os가 필요합니다", file=sys.stderr)
        return 2

    with open(args.baseline, encoding="utf-8") as f:
        baseline = json.load(f)
    limit = baseline.get(args.key, {}).get(args.os)
    if limit is None:
        print(f"기준선이 없습니다: {args.key}.{args.os}. {args.baseline}에 {count}을(를) 적으세요.", file=sys.stderr)
        return 1

    if count > limit:
        print(f"::error title=clippy 경고 증가::{args.key}/{args.os}: {count}개 > 기준선 {limit}개")
        print("\n--- 경고 전체 ---")
        for rendered in warnings.values():
            print(rendered)
        return 1
    if count < limit:
        print(f"::notice title=clippy 기준선 낮추기::{args.key}/{args.os}: {count}개 < 기준선 {limit}개. {args.baseline}의 값을 {count}(으)로 낮추세요.")
    else:
        print(f"기준선 {limit}개와 같습니다.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
