// 변경 적용 흐름(frontend-design.md 4.5, 6장): 저장은 항상 미리보기 → 확인을 거친다.
// 화면은 requestChange만 부르고, App에 하나 있는 ChangeDialog가 미리보기·확인·결과를 맡는다.
//
// - directory: 기준정보 변경 묶음. 서버 미리보기(POST /directory/changes/preview)를 보이고 같은 묶음을 적용한다.
// - action: 기준정보 밖의 동작(기기 삭제, 사용자 기기 만료). 서버 미리보기가 없어 화면이 줄 글을 준다.
import type { DiffLine } from '@sumunjang/ui-shared';
import type { Change } from './api/types';

export type ChangeRequest =
  | { type: 'directory'; title: string; changes: Change[] }
  | {
      type: 'action';
      title: string;
      /** 무엇이 일어나는지(줄마다 '+'/'−'로 시작하면 차이처럼 보인다) */
      lines: string[];
      /** 값이 있으면 lines 대신 이 차이를 그대로 보인다(들여쓰기를 지켜야 하는 설정 JSON 등) */
      diff?: DiffLine[];
      /** 값이 있으면 이 이름을 입력해야 버튼이 켜진다 */
      confirm_name?: string;
      button: string;
      danger?: boolean;
      run: () => Promise<string>;
    };

/** 적용 결과: 기준정보면 새 세대, 동작이면 결과 문장 */
export type ChangeResult = { generation?: number; message: string };

interface Pending { req: ChangeRequest; resolve: (r: ChangeResult | null) => void }

// 요청 본문은 그대로 서버(JSON)로 가므로 깊은 반응형 프록시로 감싸지 않는다(raw).
class ChangeState {
  current = $state.raw<Pending | null>(null);
}
export const changeState = new ChangeState();

export function requestChange(req: ChangeRequest): Promise<ChangeResult | null> {
  changeState.current?.resolve(null);
  return new Promise((resolve) => { changeState.current = { req, resolve }; });
}

export function finishChange(r: ChangeResult | null): void {
  const c = changeState.current;
  changeState.current = null;
  c?.resolve(r);
}
