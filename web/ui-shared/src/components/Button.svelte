<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { HTMLButtonAttributes } from 'svelte/elements';
  import Icon from './Icon.svelte';
  import type { IconName } from '../lib/icons';

  type Props = HTMLButtonAttributes & {
    variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
    size?: 'm' | 's';
    icon?: IconName;
    /** 아이콘만 있는 버튼이면 반드시 label을 준다(aria-label). */
    label?: string;
    loading?: boolean;
    children?: Snippet;
  };
  let { variant = 'secondary', size = 'm', icon, label, loading = false, disabled, type = 'button', children, onclick, ...rest }: Props = $props();

  // `form="<id>"`로 바깥 폼을 제출하는 버튼(대화상자 아래쪽 저장 등). macOS 앱의 WKWebView에서는 이 연결이
  // 맺어지지 않아 눌러도 제출되지 않았다(Enter만 됐다). 그래서 그 폼을 직접 requestSubmit()한다.
  // 검사(required 등)와 submit 이벤트는 기본 제출과 같다.
  function click(e: MouseEvent & { currentTarget: EventTarget & HTMLButtonElement }) {
    onclick?.(e);
    if (e.defaultPrevented || type !== 'submit' || !rest.form) return;
    const target = document.getElementById(rest.form);
    if (!(target instanceof HTMLFormElement)) return;
    e.preventDefault();
    target.requestSubmit();
  }
</script>

<button
  {...rest}
  {type}
  onclick={click}
  class="btn {variant} {size}"
  class:icon-only={!children}
  disabled={disabled || loading}
  aria-busy={loading || undefined}
  aria-label={label}
  title={!children ? label : rest.title}
>
  {#if loading}<span class="spin" aria-hidden="true"></span>{:else if icon}<Icon name={icon} />{/if}
  {#if children}<span class="txt">{@render children()}</span>{/if}
</button>

<style>
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: var(--sp-2);
    min-height: var(--control-h); min-width: 64px; padding: 0 var(--sp-3);
    border: 1px solid var(--border); border-radius: var(--radius-s);
    background: var(--surface); color: var(--text);
    font-size: var(--fs-13); font-weight: 550; line-height: 1.2; cursor: pointer;
    transition: background var(--dur), border-color var(--dur);
  }
  .txt { white-space: normal; text-align: center; }
  .btn.s { min-height: 26px; min-width: 0; padding: 0 var(--sp-2); font-size: var(--fs-12); }
  .btn.icon-only { min-width: var(--control-h); padding: 0; }
  .btn.s.icon-only { min-width: 26px; }
  .btn:hover:not(:disabled) { background: var(--surface-2); }
  .btn:active:not(:disabled) { transform: translateY(1px); }
  .primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
  .primary:hover:not(:disabled) { background: color-mix(in srgb, var(--accent) 88%, var(--text)); }
  .danger { background: var(--danger); border-color: var(--danger); color: var(--on-accent); }
  .danger:hover:not(:disabled) { background: color-mix(in srgb, var(--danger) 88%, var(--text)); }
  .ghost { background: transparent; border-color: transparent; }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .spin {
    width: 12px; height: 12px; border-radius: 50%;
    border: 2px solid currentColor; border-right-color: transparent;
    animation: spin 0.8s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
</style>
