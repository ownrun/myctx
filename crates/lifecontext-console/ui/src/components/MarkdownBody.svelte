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
    activeFindIndex?: number;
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
    activeFindIndex = -1,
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
      {#if block.level === 1}
        <h1 id={nested ? undefined : block.id}>
          <MarkdownInlines nodes={block.inlines} {activeFindIndex} {onNavigatePermalink} />
        </h1>
      {:else if block.level === 2}
        <h2 id={nested ? undefined : block.id}>
          <MarkdownInlines nodes={block.inlines} {activeFindIndex} {onNavigatePermalink} />
        </h2>
      {:else if block.level === 3}
        <h3 id={nested ? undefined : block.id}>
          <MarkdownInlines nodes={block.inlines} {activeFindIndex} {onNavigatePermalink} />
        </h3>
      {:else if block.level === 4}
        <h4 id={nested ? undefined : block.id}>
          <MarkdownInlines nodes={block.inlines} {activeFindIndex} {onNavigatePermalink} />
        </h4>
      {:else if block.level === 5}
        <h5 id={nested ? undefined : block.id}>
          <MarkdownInlines nodes={block.inlines} {activeFindIndex} {onNavigatePermalink} />
        </h5>
      {:else}
        <h6 id={nested ? undefined : block.id}>
          <MarkdownInlines nodes={block.inlines} {activeFindIndex} {onNavigatePermalink} />
        </h6>
      {/if}
    {:else if block.kind === 'paragraph'}
      <p><MarkdownInlines nodes={block.inlines} {activeFindIndex} {onNavigatePermalink} /></p>
    {:else if block.kind === 'blockquote'}
      <blockquote>
        <MarkdownBody
          blocks={block.blocks}
          nested={true}
          {activeFindIndex}
          {onNavigatePermalink}
          {onCopyError}
        />
      </blockquote>
    {:else if block.kind === 'list'}
      {#if block.ordered}
        <ol>
          {#each block.items as item, itemIdx (itemIdx)}
            <li>
              <MarkdownInlines nodes={item.inlines} {activeFindIndex} {onNavigatePermalink} />
              {#if item.children.length > 0}
                <MarkdownBody
                  blocks={item.children}
                  nested={true}
                  {activeFindIndex}
                  {onNavigatePermalink}
                  {onCopyError}
                />
              {/if}
            </li>
          {/each}
        </ol>
      {:else}
        <ul>
          {#each block.items as item, itemIdx (itemIdx)}
            <li>
              <MarkdownInlines nodes={item.inlines} {activeFindIndex} {onNavigatePermalink} />
              {#if item.children.length > 0}
                <MarkdownBody
                  blocks={item.children}
                  nested={true}
                  {activeFindIndex}
                  {onNavigatePermalink}
                  {onCopyError}
                />
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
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
        <pre><code>{#if block.segments}{#each block.segments as seg, sIdx (sIdx)}{#if seg.matchIdx !== null}<mark id="find-m-{seg.matchIdx}" class="doc-find-hit {seg.matchIdx === activeFindIndex ? 'doc-find-hit-active' : ''}">{seg.text}</mark>{:else}{seg.text}{/if}{/each}{:else}{block.code}{/if}</code></pre>
      </div>
    {:else if block.kind === 'hr'}
      <hr />
    {:else if block.kind === 'table'}
      <div class="md-table-wrap">
        <table>
          <thead>
            <tr>
              {#each block.headers as cell, cIdx (cIdx)}
                <th><MarkdownInlines nodes={cell} {activeFindIndex} {onNavigatePermalink} /></th>
              {/each}
            </tr>
          </thead>
          <tbody>
            {#each block.rows as row, rIdx (rIdx)}
              <tr>
                {#each row as cell, cIdx (cIdx)}
                  <td><MarkdownInlines nodes={cell} {activeFindIndex} {onNavigatePermalink} /></td>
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
      {#if sec.heading.level === 2}
        <h2 id={sec.heading.id} class="md-heading-collapsible">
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
          <span><MarkdownInlines nodes={sec.heading.inlines} {activeFindIndex} {onNavigatePermalink} /></span>
        </h2>
      {:else}
        <h3 id={sec.heading.id} class="md-heading-collapsible">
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
          <span><MarkdownInlines nodes={sec.heading.inlines} {activeFindIndex} {onNavigatePermalink} /></span>
        </h3>
      {/if}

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
