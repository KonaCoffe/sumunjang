<script lang="ts">
  // 연결 만들기·고치기. 항목은 term-cli 스키마(term_schema)를 따라 그린다.
  import { Banner, Button, Dialog, Select, TextInput, Toggle, t } from '@sumunjang/ui-shared';
  import { stripDefaults, withDefaults } from '../lib/logic';
  import type { Node, OptionSpec, Protocol, ProtocolInfo } from '../lib/types';

  let {
    open = $bindable(false),
    schema,
    node = null,
    folder = false,
    onsave,
  }: {
    open?: boolean;
    schema: ProtocolInfo[];
    /** 고칠 노드. 없으면 새로 만든다. */
    node?: Node | null;
    /** 새 폴더 */
    folder?: boolean;
    onsave: (n: Node) => Promise<void>;
  } = $props();

  let name = $state('');
  let protocol = $state<Protocol>('ssh');
  let host = $state('');
  let port = $state('');
  let user = $state('');
  let keyFile = $state('');
  let options = $state<Record<string, unknown>>({});
  let error = $state('');
  let busy = $state(false);

  const isFolder = $derived(folder || node?.kind === 'folder');
  const info = $derived(schema.find((p) => p.id === protocol) ?? schema[0]);
  const groups = $derived.by(() => {
    const m = new Map<string, OptionSpec[]>();
    for (const o of info?.options ?? []) m.set(o.group, [...(m.get(o.group) ?? []), o]);
    return [...m.entries()];
  });

  // 열 때마다 값을 채운다.
  $effect(() => {
    if (!open) return;
    const c = node?.conn;
    name = node?.name ?? '';
    const proto = c?.protocol ?? 'ssh';
    protocol = proto;
    host = c?.host ?? '';
    port = c?.port ? String(c.port) : '';
    user = c?.user ?? '';
    keyFile = c?.keyFile ?? '';
    const p = schema.find((x) => x.id === proto);
    options = p ? withDefaults(p, c?.options) : {};
    error = '';
  });

  function changeProtocol(p: Protocol) {
    const next = schema.find((x) => x.id === p);
    if (next) options = withDefaults(next);
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    if (!isFolder && !host.trim()) {
      error = t('conn.hostRequired');
      return;
    }
    // type="number" 칸은 숫자로 묶이므로(빈 칸이면 null) 문자열로 바꿔서 본다.
    const portText = String(port ?? '').trim();
    const portNum = portText ? Number(portText) : 0;
    if (!Number.isInteger(portNum) || portNum < 0 || portNum > 65535) {
      error = t('conn.portInvalid');
      return;
    }
    const out: Node = isFolder
      ? { id: node?.id ?? '', name: name.trim() || t('conn.newFolder'), kind: 'folder', children: node?.children }
      : {
          id: node?.id ?? '',
          name: name.trim() || host.trim(),
          kind: 'session',
          note: node?.note,
          color: node?.color,
          conn: {
            protocol,
            host: host.trim(),
            port: portNum || undefined,
            user: user.trim() || undefined,
            keyFile: info?.fields.includes('keyFile') && keyFile.trim() ? keyFile.trim() : undefined,
            options: stripDefaults(info, options),
          },
        };
    busy = true;
    try {
      await onsave(out);
      open = false;
    } catch (err) {
      error = String(err);
    } finally {
      busy = false;
    }
  }

  const str = (k: string) => String(options[k] ?? '');
</script>

<Dialog bind:open title={node ? t('conn.edit') : isFolder ? t('conn.newFolder') : t('conn.new')} size={isFolder ? 's' : 'l'}>
  <form id="conn-form" class="form" onsubmit={submit}>
    <TextInput label={t('conn.name')} bind:value={name} />
    {#if !isFolder}
      <div class="grid">
        <Select
          label={t('conn.protocol')}
          bind:value={protocol}
          options={schema.map((p) => ({ value: p.id, label: p.label }))}
          onchange={changeProtocol}
          disabled={!!node}
        />
        <TextInput label={t('conn.host')} bind:value={host} mono spellcheck={false} required />
        <TextInput label={t('conn.port')} bind:value={port} type="number" min="1" max="65535" placeholder={String(info?.defaultPort ?? '')} />
        {#if info?.fields.includes('user')}
          <TextInput label={t('conn.user')} bind:value={user} mono spellcheck={false} />
        {/if}
        {#if info?.fields.includes('keyFile')}
          <TextInput label={t('conn.keyFile')} bind:value={keyFile} mono spellcheck={false} placeholder="~/.ssh/id_ed25519" />
        {/if}
      </div>
      {#each groups as [group, opts] (group)}
        <fieldset>
          <legend>{group}</legend>
          <div class="grid">
            {#each opts as o (o.key)}
              {#if o.type === 'bool'}
                <Toggle label={o.label} checked={options[o.key] === true} onchange={(v) => (options[o.key] = v)} />
              {:else if o.type === 'enum'}
                <Select label={o.label} value={str(o.key)} options={(o.choices ?? []).map((c) => ({ value: c, label: c }))} onchange={(v) => (options[o.key] = v)} />
              {:else if o.type === 'int'}
                <TextInput
                  label={o.label}
                  type="number"
                  value={str(o.key)}
                  min={o.min || undefined}
                  max={o.max || undefined}
                  hint={o.help}
                  oninput={(e) => (options[o.key] = Number((e.currentTarget as HTMLInputElement).value))}
                />
              {:else}
                <TextInput label={o.label} value={str(o.key)} hint={o.help} mono={o.type === 'path'} oninput={(e) => (options[o.key] = (e.currentTarget as HTMLInputElement).value)} />
              {/if}
            {/each}
          </div>
        </fieldset>
      {/each}
    {/if}
    {#if error}<Banner kind="danger">{error}</Banner>{/if}
  </form>
  {#snippet footer()}
    <Button onclick={() => (open = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="conn-form" loading={busy}>{t('common.save')}</Button>
  {/snippet}
</Dialog>

<style>
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: var(--sp-3); align-items: end; }
  fieldset { border: 1px solid var(--border); border-radius: var(--radius-m); padding: var(--sp-3); margin: 0; }
  legend { font-size: var(--fs-13); color: var(--text-muted); padding: 0 4px; }
</style>
