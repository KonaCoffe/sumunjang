<script lang="ts">
  import type { Snippet } from 'svelte';
  import { SHAPE, type BadgeKind } from '../lib/status';

  let { kind, children, subtle = false }: { kind: BadgeKind; children: Snippet; subtle?: boolean } = $props();
</script>

<span class="badge {kind}" class:subtle><span class="shape" aria-hidden="true">{SHAPE[kind]}</span>{@render children()}</span>

<style>
  .badge {
    display: inline-flex; align-items: center; gap: 5px; white-space: nowrap;
    font-size: var(--fs-13); font-weight: 550; line-height: 1.3;
  }
  .badge:not(.subtle) { padding: 1px 8px; border-radius: var(--radius-s); background: var(--surface-2); }
  .shape { font-size: 0.85em; }
  .ok { color: var(--ok-text); }
  .warn { color: var(--warn-text); }
  .danger { color: var(--danger-text); }
  .relay { color: var(--relay-text); }
  .offline { color: var(--text-muted); }
  .locked { color: var(--locked); }
  .accent { color: var(--accent-text); }
  .ok:not(.subtle) { background: var(--ok-soft); }
  .warn:not(.subtle) { background: var(--warn-soft); }
  .danger:not(.subtle) { background: var(--danger-soft); }
  .relay:not(.subtle) { background: color-mix(in srgb, var(--relay) 12%, transparent); }
</style>
