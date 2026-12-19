export interface Column<T> {
  key: string;
  label: string;
  /** CSS grid 트랙 크기. 기본 1fr. */
  width?: string;
  sortable?: boolean;
  /** 숫자처럼 오른쪽 정렬할 열. */
  align?: 'start' | 'end';
  mono?: boolean;
  /** 정렬·필터·기본 표시에 쓸 값. 없으면 row[key]. */
  value?: (row: T) => string | number | null | undefined;
  /** 글자 필터 대상에서 뺀다. */
  noFilter?: boolean;
}

export type SortDir = 'asc' | 'desc';
export interface SortState { key: string; dir: SortDir }

export function cellValue<T>(row: T, col: Column<T>): string | number | null | undefined {
  return col.value ? col.value(row) : (row as Record<string, unknown>)[col.key] as string | number | null | undefined;
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

export function filterRows<T>(rows: T[], cols: Column<T>[], q: string): T[] {
  const needle = q.trim().toLowerCase();
  if (!needle) return rows;
  const fc = cols.filter((c) => !c.noFilter);
  return rows.filter((r) => fc.some((c) => {
    const v = cellValue(r, c);
    return v !== null && v !== undefined && String(v).toLowerCase().includes(needle);
  }));
}

export function sortRows<T>(rows: T[], cols: Column<T>[], sort: SortState | null): T[] {
  if (!sort) return rows;
  const col = cols.find((c) => c.key === sort.key);
  if (!col) return rows;
  const sign = sort.dir === 'asc' ? 1 : -1;
  // 원본을 바꾸지 않는다. 값이 없는 행은 방향과 상관없이 맨 뒤로.
  return rows.slice().sort((a, b) => {
    const x = cellValue(a, col), y = cellValue(b, col);
    const xe = x === null || x === undefined || x === '', ye = y === null || y === undefined || y === '';
    if (xe || ye) return xe === ye ? 0 : xe ? 1 : -1;
    if (typeof x === 'number' && typeof y === 'number') return (x - y) * sign;
    return collator.compare(String(x), String(y)) * sign;
  });
}

/** 가상 스크롤 창: 화면에 보이는 행 범위(+여유분). */
export function windowRange(total: number, scrollTop: number, viewport: number, rowH: number, overscan = 6): [number, number] {
  const first = Math.max(0, Math.floor(scrollTop / rowH) - overscan);
  const last = Math.min(total, Math.ceil((scrollTop + viewport) / rowH) + overscan);
  return [first, Math.max(first, last)];
}
