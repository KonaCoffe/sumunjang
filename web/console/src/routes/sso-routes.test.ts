// SSO 관리 화면을 mock API로 그려 본다(실행 중 오류, 버튼 끄기, 비밀값 한 번 보이기).
import { beforeAll, describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { registerMessages, setLocale } from '@sumunjang/ui-shared';
import ko from '../i18n/ko.json';
import { MockApi } from '../lib/api/mock';

const g = globalThis as { __sumunjangApi?: unknown };

async function as(name: string) {
  const api = new MockApi();
  await api.signIn({ username: name, password: 'pw' });
  g.__sumunjangApi = api;
  const { resume } = await import('../lib/session.svelte');
  await resume();
  return api;
}

beforeAll(async () => {
  registerMessages('ko', ko);
  await setLocale('ko');
  await as('admin');
});

describe('SSO 관리 화면', () => {
  it('SSO 앱 목록이 그려진다', async () => {
    const { default: SsoApps } = await import('./SsoApps.svelte');
    render(SsoApps);
    expect(await screen.findByText('사내 위키', {}, { timeout: 3000 })).toBeTruthy();
    // 비밀값은 목록에 그리지 않는다
    expect(screen.queryByText('ksec_mock_wiki_0002')).toBeNull();
  });

  it('보안: 잠금 표와 해제 버튼', async () => {
    const { default: Security } = await import('./Security.svelte');
    render(Security, { params: {} });
    expect(await screen.findByText('203.0.113.9', {}, { timeout: 3000 })).toBeTruthy();
    expect(screen.getAllByRole('button', { name: '잠금 해제' }).length).toBe(2);
  });

  it('보안: 서명 키 탭', async () => {
    const { default: Security } = await import('./Security.svelte');
    render(Security, { params: { tab: 'keys' } });
    expect(await screen.findByText('k-0002', {}, { timeout: 3000 })).toBeTruthy();
    expect((screen.getByRole('button', { name: '키 교체' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('사용자: 계정 하나의 표에 권한이 보이고 SUPER_ADMIN은 추가할 수 있다', async () => {
    const { default: Users } = await import('./Users.svelte');
    render(Users, { params: {} });
    expect(await screen.findByText('최고 관리자', {}, { timeout: 3000 })).toBeTruthy();
    expect(screen.getAllByText('사용자').length).toBeGreaterThan(0);
    expect((screen.getByRole('button', { name: /사용자 추가/ }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('설정: SSO 서버 설정을 고치면 차이 보기 버튼이 켜진다', async () => {
    const { default: Ed } = await import('../components/SsoConfigEditor.svelte');
    render(Ed);
    const ta = (await screen.findByLabelText('설정(JSON)', {}, { timeout: 3000 })) as HTMLTextAreaElement;
    const btn = screen.getByRole('button', { name: '차이 보기 후 저장' }) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    await fireEvent.input(ta, { target: { value: ta.value.replace('"enabled": true', '"enabled": false') } });
    await waitFor(() => expect(btn.disabled).toBe(false));
    expect(screen.getByText(/바뀐 줄 2개/)).toBeTruthy();
  });
});
