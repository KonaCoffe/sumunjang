// 스프라이트 하나(icons.svg)를 지문 붙은 파일로 내보내고, <use href="...#이름">으로 그린다.
import sprite from '../icons.svg?url';

export const spriteUrl: string = sprite;

export type IconName =
  | 'logo' | 'dashboard' | 'user' | 'group' | 'device' | 'site' | 'egress' | 'service' | 'desktop' | 'log'
  | 'settings' | 'search' | 'plus' | 'close' | 'check' | 'chevron-down' | 'chevron-right' | 'arrow-up'
  | 'arrow-down' | 'arrow-right' | 'sort' | 'alert' | 'info' | 'lock' | 'drag' | 'refresh' | 'sun' | 'moon'
  | 'globe' | 'trash' | 'key' | 'filter' | 'route' | 'external' | 'menu' | 'sidebar';
