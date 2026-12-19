import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import { flushSync, tick } from 'svelte';
import DataTable from './DataTable.svelte';
import CidrInput from './CidrInput.svelte';
import ExprEditor from './ExprEditor.svelte';
import PriorityList from './PriorityList.svelte';
import Tabs from './Tabs.svelte';
import StatusBadge from './StatusBadge.svelte';
import { createRawSnippet } from 'svelte';
import { toasts, undoable } from '../lib/toast.svelte';
import type { Column } from '../lib/table';

type Row = { id: string; name: string; n: number };
const rows: Row[] = Array.from({ length: 10_000 }, (_, i) => ({ id: `d${i}`, name: `dev-${String(i).padStart(5, '0')}`, n: (i * 7919) % 10_000 }));
const cols: Column<Row>[] = [
  { key: 'name', label: '이름', sortable: true },
  { key: 'n', label: '번호', sortable: true, align: 'end' },
];

describe('DataTable', () => {
  it('1만 행 중 보이는 행만 그린다', () => {
    const { container } = render(DataTable<Row>, { props: { label: '기기', columns: cols, rows, rowKey: (r: Row) => r.id, height: 400, rowHeight: 40 } });
    const grid = screen.getByRole('grid');
    expect(grid.getAttribute('aria-rowcount')).toBe('10001');
    const drawn = container.querySelectorAll('.tr');
    expect(drawn.length).toBeLessThan(30);
    expect(drawn[0].getAttribute('aria-rowindex')).toBe('2');
  });

  it('스크롤하면 창이 옮겨 간다', async () => {
    const { container } = render(DataTable<Row>, { props: { label: '기기', columns: cols, rows, rowKey: (r: Row) => r.id, height: 400, rowHeight: 40 } });
    const grid = screen.getByRole('grid');
    grid.scrollTop = 40 * 5000;
    await fireEvent.scroll(grid);
    const first = container.querySelector('.tr')!;
    const idx = Number(first.getAttribute('aria-rowindex'));
    expect(idx).toBeGreaterThan(4990);
    expect(idx).toBeLessThan(5003);
  });

  it('머리줄로 정렬하고 aria-sort를 바꾼다', async () => {
    const { container } = render(DataTable<Row>, { props: { label: '기기', columns: cols, rows: rows.slice(0, 50), rowKey: (r: Row) => r.id } });
    const btn = screen.getByRole('button', { name: /번호/ });
    await fireEvent.click(btn);
    expect(btn.closest('[role=columnheader]')!.getAttribute('aria-sort')).toBe('ascending');
    const nums = () => [...container.querySelectorAll('.tr')].map((r) => Number(r.children[1].textContent));
    const asc = nums();
    expect(asc).toEqual([...asc].sort((a, b) => a - b));
    await fireEvent.click(btn);
    expect(btn.closest('[role=columnheader]')!.getAttribute('aria-sort')).toBe('descending');
    expect(nums()[0]).toBe(Math.max(...rows.slice(0, 50).map((r) => r.n)));
  });

  it('글자 필터와 빈 상태', async () => {
    const r = render(DataTable<Row>, { props: { label: '기기', columns: cols, rows: rows.slice(0, 100), rowKey: (r: Row) => r.id, filter: 'dev-0004' } });
    expect(screen.getByRole('grid').getAttribute('aria-rowcount')).toBe('11');
    await r.rerender({ label: '기기', columns: cols, rows: rows.slice(0, 100), rowKey: (r: Row) => r.id, filter: '없는-이름' });
    expect(screen.getByText('조건에 맞는 항목이 없습니다.')).toBeTruthy();
  });

  it('키보드로 이동하고 Enter로 연다', async () => {
    const onactivate = vi.fn();
    render(DataTable<Row>, { props: { label: '기기', columns: cols, rows: rows.slice(0, 20), rowKey: (r: Row) => r.id, onactivate } });
    const grid = screen.getByRole('grid');
    grid.focus();
    await fireEvent.keyDown(grid, { key: 'ArrowDown' });
    await fireEvent.keyDown(grid, { key: 'ArrowDown' });
    expect(grid.getAttribute('aria-activedescendant')).toMatch(/r2$/);
    await fireEvent.keyDown(grid, { key: 'End' });
    await fireEvent.keyDown(grid, { key: 'Enter' });
    expect(onactivate).toHaveBeenCalledWith(rows[19]);
  });
});

describe('CidrInput', () => {
  it('형식 오류를 보이고 호스트 비트 정규화를 제안한다', async () => {
    render(CidrInput, { props: { label: '목적지', value: '10.20.4.8/16' } });
    const input = screen.getByLabelText('목적지') as HTMLInputElement;
    const fix = screen.getByRole('button', { name: '10.20.0.0/16로 바꾸기' });
    await fireEvent.click(fix);
    expect(input.value).toBe('10.20.0.0/16');
    await fireEvent.input(input, { target: { value: '10.20.0.300/16' } });
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByText(/0~255/)).toBeTruthy();
  });
});

describe('ExprEditor', () => {
  it('오류 위치에 밑줄을 긋고 이유를 보인다', async () => {
    const { container } = render(ExprEditor, { props: { label: '조건식', value: 'dept == "dev" and', attrs: ['dept', 'status'] } });
    expect(screen.getByText(/값이나 속성 이름이 와야 합니다/)).toBeTruthy();
    expect(container.querySelector('.bad')).toBeTruthy();
    const input = screen.getByLabelText('조건식');
    await fireEvent.input(input, { target: { value: 'team == "x"' } });
    expect(screen.getByText(/알 수 없는 속성: team/)).toBeTruthy();
    expect(container.querySelector('.bad')!.textContent).toBe('team');
    await fireEvent.input(input, { target: { value: 'dept == "dev"' } });
    expect(screen.getByText('문법 정상')).toBeTruthy();
  });
});

describe('PriorityList', () => {
  it('Alt+↓로 순서를 바꾸고 알린다', async () => {
    const onreorder = vi.fn();
    const row = createRawSnippet((x: () => string) => ({ render: () => `<div role="cell">${x()}</div>` }));
    render(PriorityList<string>, { props: { label: '규칙', items: ['a', 'b', 'c'], key: (x: string) => x, name: (x: string) => x, row, onreorder } });
    const handle = screen.getByRole('button', { name: /^a 끌어서/ });
    await fireEvent.keyDown(handle, { key: 'ArrowDown', altKey: true });
    expect(onreorder).toHaveBeenCalledWith(['b', 'a', 'c']);
    expect(screen.getByText('a을(를) 2번째로 옮겼습니다.')).toBeTruthy();
    expect((screen.getByRole('button', { name: 'c 아래로' }) as HTMLButtonElement).disabled).toBe(true);
  });
});

describe('Tabs', () => {
  it('화살표로 탭을 옮긴다', async () => {
    const onchange = vi.fn();
    render(Tabs, { props: { label: '보기', tabs: [{ id: 'a', label: '요약' }, { id: 'b', label: '기기별 보기' }], selected: 'a', onchange } });
    const first = screen.getByRole('tab', { name: '요약' });
    await fireEvent.keyDown(first, { key: 'ArrowRight' });
    expect(onchange).toHaveBeenCalledWith('b');
    expect(screen.getByRole('tab', { name: '기기별 보기' }).getAttribute('aria-selected')).toBe('true');
  });
});

describe('StatusBadge', () => {
  it('색과 함께 모양 글리프를 쓴다', () => {
    const children = createRawSnippet(() => ({ render: () => '<span>중계</span>' }));
    const { container } = render(StatusBadge, { props: { kind: 'relay', children } });
    expect(container.textContent).toContain('◆');
    expect(container.textContent).toContain('중계');
  });
});

describe('undoable 토스트', () => {
  it('되돌리면 commit을 부르지 않는다', async () => {
    vi.useFakeTimers();
    const commit = vi.fn(), undo = vi.fn();
    undoable('규칙 삭제', '되돌리기', commit, undo);
    expect(toasts.length).toBe(1);
    toasts[0].action!.run();
    flushSync();
    vi.advanceTimersByTime(11_000);
    expect(undo).toHaveBeenCalled();
    expect(commit).not.toHaveBeenCalled();
    undoable('규칙 삭제', '되돌리기', commit, undo);
    vi.advanceTimersByTime(11_000);
    expect(commit).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
    await tick();
  });
});

describe('Button', () => {
  it('form 속성이 있는 제출 버튼은 그 폼을 직접 제출한다', async () => {
    const { default: Button } = await import('./Button.svelte');
    const form = document.createElement('form');
    form.id = 'outer-form';
    const submitted = vi.fn((e: Event) => e.preventDefault());
    form.addEventListener('submit', submitted);
    document.body.append(form);
    render(Button, { props: { type: 'submit', form: 'outer-form', children: createRawSnippet(() => ({ render: () => '<span>저장</span>' })) } });
    await fireEvent.click(screen.getByRole('button', { name: '저장' }));
    expect(submitted).toHaveBeenCalledTimes(1);
    form.remove();
  });
});
