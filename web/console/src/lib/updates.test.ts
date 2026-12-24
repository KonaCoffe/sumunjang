import { describe, expect, it } from 'vitest';
import type { AvailableUpdate, DeviceUpdateView } from './api/types';
import { eligible, isNewer, needsUpdate } from './updates';
import { MockApi } from './api/mock';

describe('중앙 배포 계산', () => {
  it('버전은 숫자로 비교한다', () => {
    expect(isNewer('0.10.0', '0.9.9')).toBe(true);
    expect(isNewer('0.2', '0.2.0')).toBe(false);
    expect(isNewer('0.3.0-rc', '0.2.0')).toBe(false);
  });
  it('OS·채널이 같고 보고한 적 있는 기기만 대상이다', () => {
    const u = { os: 'macos', channel: 'stable', version: '0.3.0' } as AvailableUpdate;
    const d = (device_id: string, os: string, channel: string | null, version: string) =>
      ({ device_id, os, version, update: channel ? { channel } : null }) as unknown as DeviceUpdateView;
    const all = [d('a', 'macos', 'stable', '0.2.0'), d('b', 'macos', 'beta', '0.2.0'), d('c', 'windows', 'stable', '0.2.0'), d('d', 'macos', null, '0.1.0'), d('e', 'macos', 'stable', '0.3.0')];
    expect(eligible(all, u).map((x) => x.device_id)).toEqual(['a', 'e']);
    expect(eligible(all, u).filter((x) => needsUpdate(x, u)).map((x) => x.device_id)).toEqual(['a']);
  });
  it('가짜 백엔드: 시작하면 목록에 보이고 멈추면 끝난 배포가 된다', async () => {
    const api = new MockApi();
    await api.signIn({ username: 'admin', password: 'x' });
    await api.consoleSession();
    const u = (await api.updates()).available[0];
    await expect(api.startRollout({ os: u.os, channel: u.channel, version: '9.9.9', device_ids: [], spread_secs: 0 })).rejects.toMatchObject({ code: 'version_changed' });
    const r = await api.startRollout({ os: u.os, channel: u.channel, version: u.version, device_ids: [], spread_secs: 0 });
    expect((await api.updates()).rollouts.find((x) => x.id === r.id)?.counts?.total).toBeGreaterThan(0);
    await api.stopRollout(r.id);
    expect((await api.updates()).rollouts.find((x) => x.id === r.id)?.stopped_at).toBeTruthy();
  });
});
