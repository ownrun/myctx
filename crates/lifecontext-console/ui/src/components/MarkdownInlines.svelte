<script lang="ts">
  import MarkdownInlines from './MarkdownInlines.svelte';
  import type { InlineNode } from '../lib/markdown';

  interface Props {
    nodes: InlineNode[];
    onNavigatePermalink?: (href: string) => void;
  }

  let { nodes, onNavigatePermalink }: Props = $props();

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

{#each nodes as node, idx (idx)}
  {#if node.kind === 'text'}
    {node.value}
  {:else if node.kind === 'code'}
    <code>{node.value}</code>
  {:else if node.kind === 'strong'}
    <strong>
      <MarkdownInlines nodes={node.children} {onNavigatePermalink} />
    </strong>
  {:else if node.kind === 'em'}
    <em>
      <MarkdownInlines nodes={node.children} {onNavigatePermalink} />
    </em>
  {:else if node.kind === 'strike'}
    <del>
      <MarkdownInlines nodes={node.children} {onNavigatePermalink} />
    </del>
  {:else if node.kind === 'link'}
    {#if node.internal}
      <a
        href={node.href}
        class="md-doc-link"
        onclick={(e) => handleInternalClick(e, node.href)}
      >
        <MarkdownInlines nodes={node.children} {onNavigatePermalink} />
      </a>
    {:else}
      <a href={node.href} target="_blank" rel="noopener noreferrer">
        <MarkdownInlines nodes={node.children} {onNavigatePermalink} />
      </a>
    {/if}
  {/if}
{/each}
