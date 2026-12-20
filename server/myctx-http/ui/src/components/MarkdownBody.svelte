<script lang="ts">
  import Icon from '../Icon.svelte';
  import MarkdownBody from './MarkdownBody.svelte';
  import MarkdownInlines from './MarkdownInlines.svelte';
  import {
    groupBlocksIntoSections,
    parseMarkdown,
    type BlockNode,
    type MarkdownSection,
  } from '../lib/markdown';
  import { copyValue } from '../types';

  interface Props {
    content?: string;
    blocks?: BlockNode[];
    sections?: MarkdownSection[];
    nested?: boolean;
    collapsible?: boolean;
    collapsedSections?: Set<string>;
    onToggleSection?: (id: string) => void;
    onNavigatePermalink?: (href: string) => void;
    onCopyError?: () => void;
  }

  let {
    content = '',
    blocks,
    sections,
    nested = false,
    collapsible = false,
    collapsedSections = new Set<string>(),
    onToggleSection,
    onNavigatePermalink,
    onCopyError,
  }: Props = $props();

  let copiedCodeKey = $state<string | null>(null);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  const resolvedBlocks = $derived(blocks ?? parseMarkdown(content).blocks);
  const resolvedSections = $derived(
    nested ? [] : (sections ?? groupBlocksIntoSections(resolvedBlocks)),
  );

  async function handleCopyCode(key: string, code: string) {
    const ok = await copyValue(code);
    if (!ok) {
      onCopyError?.();
      return;
    }
    if (copyTimer !== null) clearTimeout(copyTimer);
    copiedCodeKey = key;
    copyTimer = setTimeout(() => {
      copiedCodeKey = null;
      copyTimer = null;
    }, 1500);
  }
</script>

{#snippet renderBlocks(list: BlockNode[], scopeKey: string)}
  {#each list as block, idx (idx)}
    {#if block.kind === 'heading'}
      <svelte:element this={`h${block.level}`} id={nested ? undefined : block.id}>
        <MarkdownInlines nodes={block.inlines} {onNavigatePermalink} />
      </svelte:element>
    {:else if block.kind === 'paragraph'}
      <p><MarkdownInlines nodes={block.inlines} {onNavigatePermalink} /></p>
    {:else if block.kind === 'blockquote'}
      <blockquote>
        <MarkdownBody
          blocks={block.blocks}
          nested={true}
          {onNavigatePermalink}
          {onCopyError}
        />
      </blockquote>
    {:else if block.kind === 'list'}
      <svelte:element this={block.ordered ? 'ol' : 'ul'}>
        {#each block.items as item, itemIdx (itemIdx)}
          <li>
            <MarkdownInlines nodes={item.inlines} {onNavigatePermalink} />
            {#if item.children.length > 0}
              <MarkdownBody
                blocks={item.children}
                nested={true}
                {onNavigatePermalink}
                {onCopyError}
              />
            {/if}
          </li>
        {/each}
      </svelte:element>
    {:else if block.kind === 'code'}
      {@const codeKey = `${scopeKey}-code-${idx}`}
      <div class="md-code-block">
        <div class="md-code-head">
          <span class="md-code-lang">{block.lang || 'text'}</span>
          <button
            type="button"
            class="md-code-copy {copiedCodeKey === codeKey ? 'md-code-copy-done' : ''}"
            onclick={() => handleCopyCode(codeKey, block.code)}
          >
            <Icon name={copiedCodeKey === codeKey ? 'check' : 'copy'} size="sm" />
            <span>{copiedCodeKey === codeKey ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
        <pre><code>{block.code}</code></pre>
      </div>
    {:else if block.kind === 'hr'}
      <hr />
    {:else if block.kind === 'table'}
      <div class="md-table-wrap">
        <table>
          <thead>
            <tr>
              {#each block.headers as cell, cIdx (cIdx)}
                <th><MarkdownInlines nodes={cell} {onNavigatePermalink} /></th>
              {/each}
            </tr>
          </thead>
          <tbody>
            {#each block.rows as row, rIdx (rIdx)}
              <tr>
                {#each row as cell, cIdx (cIdx)}
                  <td><MarkdownInlines nodes={cell} {onNavigatePermalink} /></td>
                {/each}
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {/each}
{/snippet}

{#snippet renderSection(sec: MarkdownSection)}
  {#if sec.heading}
    {@const isCollapsed = collapsible && collapsedSections.has(sec.id)}
    <section class="md-section {isCollapsed ? 'md-section-collapsed' : ''}">
      <svelte:element
        this={sec.heading.level === 2 ? 'h2' : 'h3'}
        id={sec.heading.id}
        class="md-heading-collapsible"
      >
        {#if collapsible && onToggleSection}
          <button
            type="button"
            class="md-section-toggle"
            aria-expanded={!isCollapsed}
            aria-label="{isCollapsed ? 'Expand' : 'Collapse'} section"
            onclick={() => onToggleSection(sec.id)}
          >
            <span class="md-section-chevron {isCollapsed ? 'md-section-chevron-collapsed' : ''}">
              <Icon name="chevron-down" size="sm" />
            </span>
          </button>
        {/if}
        <span><MarkdownInlines nodes={sec.heading.inlines} {onNavigatePermalink} /></span>
      </svelte:element>

      {#if !isCollapsed}
        <div class="md-section-body">
          {@render renderBlocks(sec.blocks, sec.id)}
          {#each sec.subsections as sub (sub.id)}
            {@render renderSection(sub)}
          {/each}
        </div>
      {/if}
    </section>
  {:else}
    {@render renderBlocks(sec.blocks, sec.id)}
  {/if}
{/snippet}

{#if nested}
  {@render renderBlocks(resolvedBlocks, 'nested')}
{:else}
  <div class="md-body">
    {#each resolvedSections as sec (sec.id)}
      {@render renderSection(sec)}
    {/each}
  </div>
{/if}
