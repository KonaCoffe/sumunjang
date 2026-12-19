// 상대 시간("3초 전")을 다시 그리기 위한 공용 시계. 10초마다 한 번만 바뀐다.
export const clock = $state({ now: Date.now() / 1000 });
if (typeof window !== 'undefined') setInterval(() => (clock.now = Date.now() / 1000), 10_000);
