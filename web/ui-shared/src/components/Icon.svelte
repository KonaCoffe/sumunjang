<script lang="ts">
  import { spriteUrl, type IconName } from '../lib/icons';

  let { name, size = 16, label }: { name: IconName; size?: number; label?: string } = $props();
</script>

<svg
  class="icon"
  width={size}
  height={size}
  role={label ? 'img' : undefined}
  aria-label={label}
  aria-hidden={label ? undefined : 'true'}
  focusable="false"
><use href="{spriteUrl}#{name}" /></svg>

<style>
  .icon { flex: none; vertical-align: -0.2em; }
</style>
