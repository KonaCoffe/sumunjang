// 중앙 배포 화면의 계산. 버전 비교는 mesh_proto::update::is_newer와 같은 규칙이다(숫자가 아니면 높지 않다고 본다).
import type { AvailableUpdate, DeviceUpdateView } from './api/types';

/** 분산 시간(초) 선택지 */
export const SPREADS = [0, 3600, 14_400, 86_400] as const;

export function isNewer(a: string, b: string): boolean {
  const parse = (v: string) => (/^\d+(\.\d+)*$/.test(v) ? v.split('.').map(Number) : null);
  const [x, y] = [parse(a), parse(b)];
  if (!x || !y) return false;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d > 0;
  }
  return false;
}

/** 이 업데이트의 OS·채널에 있는, 신호를 받을 수 있는 기기인가(보고한 적 없는 옛 agent는 받지 못한다). */
export const canReceive = (d: DeviceUpdateView, u: AvailableUpdate): boolean => d.os === u.os && d.update?.channel === u.channel;
export const needsUpdate = (d: DeviceUpdateView, u: AvailableUpdate): boolean => isNewer(u.version, d.version);
export const eligible = (all: DeviceUpdateView[], u: AvailableUpdate): DeviceUpdateView[] => all.filter((d) => canReceive(d, u));
