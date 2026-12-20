import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  buildHeadingAncestors,
  collectCollapsibleSectionIds,
  flattenInlineText,
  groupBlocksIntoSections,
  parseInlines,
  parseMarkdown,
  sanitizeLink,
  sanitizeUrl,
} from './markdown.ts';

describe('sanitizeLink and sanitizeUrl', () => {
  it('allows safe external protocols and canonical internal console permalinks', () => {
    assert.deepEqual(sanitizeLink('https://example.com/docs?a=1'), {
      href: 'https://example.com/docs?a=1',
      internal: false,
    });
    assert.deepEqual(sanitizeLink('mailto:alice@example.com'), {
      href: 'mailto:alice@example.com',
      internal: false,
    });
    assert.deepEqual(sanitizeLink('/?space=family&tags=travel'), {
      href: '/?space=family&tags=travel',
      internal: true,
    });
    assert.equal(sanitizeUrl('http://example.org/path'), 'http://example.org/path');
  });

  it('rejects XSS, dangerous protocols, protocol-relative URLs, control chars, and draft links', () => {
    const blocked = [
      '',
      'javascript:alert(1)',
      'JAVASCRIPT:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox(1)',
      'file:///etc/passwd',
      '//evil.example/phish',
      'https://example.com\\evil',
      'https://example.com/\x00bad',
      '/?draft=secret-token',
      '/api/me',
    ];

    for (const raw of blocked) {
      assert.equal(sanitizeLink(raw), null, `expected "${raw}" to be rejected`);
      assert.equal(sanitizeUrl(raw), null);
    }
  });
});

describe('parseInlines', () => {
  it('keeps saved document, file and version links clickable after the rename', () => {
    const id = '0194f0a0-1111-7222-8333-444455556666';
    for (const view of ['', '&view=files', '&view=history&hmode=snapshot&v=3', '&view=history&v=4&cmp=2']) {
      const nodes = parseInlines(`[Policy](/?item=${id}${view})`);
      assert.deepEqual(nodes, [{
        kind: 'link',
        internal: true,
        href: `/?document=${id}${view}`,
        children: [{ kind: 'text', value: 'Policy' }],
      }]);
    }
  });

  it('parses emphasis, bold, strike, inline code, escapes, links, and bare URLs', () => {
    const nodes = parseInlines(
      'See **bold**, *em*, ~~old~~, `a*b`, foo_bar_baz, \\*lit\\*, and https://example.com/a.',
    );
    assert.equal(
      flattenInlineText(nodes),
      'See bold, em, old, a*b, foo_bar_baz, *lit*, and https://example.com/a.',
    );
    assert.equal(nodes.some((n) => n.kind === 'strong'), true);
    assert.equal(nodes.some((n) => n.kind === 'em'), true);
    assert.equal(nodes.some((n) => n.kind === 'strike'), true);
    assert.equal(nodes.some((n) => n.kind === 'code' && n.value === 'a*b'), true);
    assert.equal(
      nodes.some((n) => n.kind === 'link' && n.href === 'https://example.com/a'),
      true,
    );
  });

  it('renders markdown images as plain text placeholders and strips unsafe link targets', () => {
    const imgNodes = parseInlines('![Passport scan](https://evil.example/track.png)');
    assert.deepEqual(imgNodes, [{ kind: 'text', value: '[Image: Passport scan]' }]);

    const xssLink = parseInlines('[Click me](javascript:alert(1))');
    assert.deepEqual(xssLink, [{ kind: 'text', value: 'Click me' }]);
  });
});

describe('parseMarkdown and section grouping', () => {
  it('parses headings, lists, blockquotes, tables, code fences, and horizontal rules', () => {
    const md = [
      '# Top Title',
      '',
      '## Details ##',
      '',
      '> Quoted **note**',
      '',
      '- First item',
      '  - Nested child',
      '- Second item',
      '',
      '1. Step one',
      '2. Step two',
      '',
      '| Field | Value |',
      '| --- | ---: |',
      '| Pipe | a \\| b |',
      '',
      '```sql',
      'SELECT 1;',
      '```',
      '',
      '---',
      '',
      '### Sub Section',
      '',
      'Final paragraph.',
    ].join('\n');

    const parsed = parseMarkdown(md);
    assert.deepEqual(
      parsed.headings.map((h) => [h.level, h.text]),
      [
        [1, 'Top Title'],
        [2, 'Details'],
        [3, 'Sub Section'],
      ],
    );

    const kinds = parsed.blocks.map((b) => b.kind);
    assert.deepEqual(kinds, [
      'heading',
      'heading',
      'blockquote',
      'list',
      'list',
      'table',
      'code',
      'hr',
      'heading',
      'paragraph',
    ]);

    const unordered = parsed.blocks[3];
    assert.equal(unordered?.kind, 'list');
    if (unordered?.kind === 'list') {
      assert.equal(unordered.ordered, false);
      assert.equal(unordered.items.length, 2);
      assert.equal(unordered.items[0]?.children.length, 1);
    }

    const table = parsed.blocks[5];
    assert.equal(table?.kind, 'table');
    if (table?.kind === 'table') {
      assert.equal(table.headers.length, 2);
      assert.equal(flattenInlineText(table.rows[0]?.[1] ?? []), 'a | b');
    }

    const code = parsed.blocks[6];
    assert.equal(code?.kind, 'code');
    if (code?.kind === 'code') {
      assert.equal(code.lang, 'sql');
      assert.equal(code.code, 'SELECT 1;');
    }

    const sections = groupBlocksIntoSections(parsed.blocks);
    assert.equal(sections.length, 2);
    assert.equal(sections[1]?.heading?.level, 2);
    assert.equal(sections[1]?.subsections.length, 1);

    const collapsible = collectCollapsibleSectionIds(sections);
    assert.equal(collapsible.length, 2);

    const ancestors = buildHeadingAncestors(sections);
    const subId = sections[1]?.subsections[0]?.id ?? '';
    const topId = sections[1]?.id ?? '';
    assert.deepEqual(ancestors.get(subId), [topId, subId]);
  });

  it('returns empty output for empty markdown', () => {
    assert.deepEqual(parseMarkdown(''), { blocks: [], headings: [] });
  });
});
