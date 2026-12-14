<script lang="ts">
  import MarkdownInlines from './MarkdownInlines.svelte';
  import type { FindSegment, InlineNode } from '../lib/markdown';

  interface Props {
    nodes: InlineNode[];
    activeFindIndex?: number;
    onNavigatePermalink?: (href: string) => void;
  }

  let { nodes, activeFindIndex = -1, onNavigatePermalink }: Props = $props();

  function handleInternalClick(event: MouseEvent, href: string) {
    if (
      !onNavigatePermalink ||
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    onNavigatePermalink(href);
  }
</script>

{#snippet renderSegments(segments: FindSegment[])}
  {#each segments as seg, sIdx (sIdx)}
    {#if seg.matchIdx !== null}
      <mark
        id="find-m-{seg.matchIdx}"
        class="doc-find-hit {seg.matchIdx === activeFindIndex ? 'doc-find-hit-active' : ''}"
      >{seg.text}</mark>
    {:else}
      {seg.text}
    {/if}
  {/each}
{/snippet}

{#each nodes as node, idx (idx)}
  {#if node.kind === 'text'}
    {#if node.segments}
      {@render renderSegments(node.segments)}
    {:else}
      {node.value}
    {/if}
  {:else if node.kind === 'code'}
    <code>
      {#if node.segments}
        {@render renderSegments(node.segments)}
      {:else}
        {node.value}
      {/if}
    </code>
  {:else if node.kind === 'strong'}
    <strong>
      <MarkdownInlines
        nodes={node.children}
        {activeFindIndex}
        {onNavigatePermalink}
      />
    </strong>
  {:else if node.kind === 'em'}
    <em>
      <MarkdownInlines
        nodes={node.children}
        {activeFindIndex}
        {onNavigatePermalink}
      />
    </em>
  {:else if node.kind === 'strike'}
    <del>
      <MarkdownInlines
        nodes={node.children}
        {activeFindIndex}
        {onNavigatePermalink}
      />
    </del>
  {:else if node.kind === 'link'}
    {#if node.internal}
      <a
        href={node.href}
        class="md-doc-link"
        onclick={(e) => handleInternalClick(e, node.href)}
      >
        <MarkdownInlines
          nodes={node.children}
          {activeFindIndex}
          {onNavigatePermalink}
        />
      </a>
    {:else}
      <a href={node.href} target="_blank" rel="noopener noreferrer">
        <MarkdownInlines
          nodes={node.children}
          {activeFindIndex}
          {onNavigatePermalink}
        />
      </a>
    {/if}
  {/if}
{/each}
