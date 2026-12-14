import { buildPermalink, parsePermalink } from './permalink';

export interface FindSegment {
  text: string;
  matchIdx: number | null;
}

export type InlineNode =
  | { kind: 'text'; value: string; segments?: FindSegment[] }
  | { kind: 'code'; value: string; segments?: FindSegment[] }
  | { kind: 'strong'; children: InlineNode[] }
  | { kind: 'em'; children: InlineNode[] }
  | { kind: 'strike'; children: InlineNode[] }
  | { kind: 'link'; href: string; internal?: boolean; children: InlineNode[] };

export interface ListItemNode {
  inlines: InlineNode[];
  children: BlockNode[];
}

export interface HeadingBlockNode {
  kind: 'heading';
  id: string;
  level: 1 | 2 | 3 | 4 | 5 | 6;
  inlines: InlineNode[];
}

export type BlockNode =
  | HeadingBlockNode
  | { kind: 'paragraph'; inlines: InlineNode[] }
  | { kind: 'blockquote'; blocks: BlockNode[] }
  | { kind: 'list'; ordered: boolean; items: ListItemNode[] }
  | { kind: 'code'; lang: string; code: string; segments?: FindSegment[] }
  | { kind: 'hr' }
  | { kind: 'table'; headers: InlineNode[][]; rows: InlineNode[][][] };

export interface HeadingEntry {
  id: string;
  level: 1 | 2 | 3 | 4 | 5 | 6;
  text: string;
}

export interface ParsedMarkdown {
  blocks: BlockNode[];
  headings: HeadingEntry[];
}

export interface MarkdownSection {
  id: string;
  heading: HeadingBlockNode | null;
  parentId: string | null;
  blocks: BlockNode[];
  subsections: MarkdownSection[];
}

export interface AnnotatedSectionsResult {
  sections: MarkdownSection[];
  totalMatches: number;
  matchesCapped: boolean;
  matchSectionIds: string[][];
}

const MAX_NESTING_DEPTH = 8;
const MAX_PARSE_CHARS = 150_000;
const MAX_INLINE_SCAN = 2048;
export const MAX_FIND_QUERY_LEN = 200;
export const MAX_FIND_MATCHES = 500;
const ALLOWED_PROTOCOLS = new Set(['https:', 'http:', 'mailto:']);

interface InlineScanState {
  budget: number;
  noCloseBracket: boolean;
  noCloseStar2: boolean;
  noCloseUnder2: boolean;
  noCloseStrike: boolean;
  noCloseStar: boolean;
  noCloseUnder: boolean;
}

function createScanState(len: number): InlineScanState {
  return {
    budget: Math.max(4096, len * 4),
    noCloseBracket: false,
    noCloseStar2: false,
    noCloseUnder2: false,
    noCloseStrike: false,
    noCloseStar: false,
    noCloseUnder: false,
  };
}

export interface SanitizedLink {
  href: string;
  internal: boolean;
}

function sanitizeInternalSearch(search: string): SanitizedLink | null {
  if (!search.startsWith('?')) return null;
  const parsedState = parsePermalink(search);
  // Never allow untrusted Markdown links to trigger one-shot ?draft= tokens
  parsedState.draft = null;
  const canonical = buildPermalink(parsedState);
  if (!canonical.startsWith('/?')) return null;
  return { href: canonical, internal: true };
}

export function sanitizeLink(raw: string): SanitizedLink | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('//') || trimmed.includes('\\')) return null;
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return null;
  }

  // Allow ONLY exact internal Console permalinks starting with "/?"
  if (trimmed.startsWith('/?')) {
    try {
      const parsed = new URL(trimmed, 'http://local.invalid');
      if (parsed.pathname !== '/' || !parsed.search.startsWith('?')) return null;
      return sanitizeInternalSearch(parsed.search);
    } catch {
      return null;
    }
  }

  try {
    const parsed = new URL(trimmed);
    if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) return null;
    if (
      typeof window !== 'undefined' &&
      window.location?.origin &&
      parsed.origin === window.location.origin &&
      parsed.pathname === '/' &&
      parsed.search.startsWith('?')
    ) {
      return sanitizeInternalSearch(parsed.search);
    }
    return { href: parsed.href, internal: false };
  } catch {
    return null;
  }
}

export function sanitizeUrl(raw: string): string | null {
  return sanitizeLink(raw)?.href ?? null;
}

export function flattenInlineText(nodes: InlineNode[]): string {
  let out = '';
  for (const node of nodes) {
    if (node.kind === 'text' || node.kind === 'code') {
      out += node.value;
    } else {
      out += flattenInlineText(node.children);
    }
  }
  return out;
}

function pushText(nodes: InlineNode[], value: string) {
  if (!value) return;
  const last = nodes[nodes.length - 1];
  if (last && last.kind === 'text') {
    last.value += value;
  } else {
    nodes.push({ kind: 'text', value });
  }
}

function findMatchingBracket(
  src: string,
  openIdx: number,
  state: InlineScanState,
): number {
  if (state.noCloseBracket || state.budget <= 0) return -1;
  let depth = 0;
  let sawClose = false;
  const limit = Math.min(src.length, openIdx + MAX_INLINE_SCAN);
  for (let i = openIdx; i < limit; i++) {
    if (--state.budget <= 0) return -1;
    const ch = src[i];
    if (ch === '\\' && i + 1 < limit) {
      i++;
      continue;
    }
    if (ch === '[') depth++;
    else if (ch === ']') {
      sawClose = true;
      depth--;
      if (depth === 0) return i;
    }
  }
  if (!sawClose && limit === src.length) {
    state.noCloseBracket = true;
  }
  return -1;
}

function findMatchingParen(
  src: string,
  openIdx: number,
  state: InlineScanState,
): number {
  if (state.budget <= 0) return -1;
  let depth = 0;
  const limit = Math.min(src.length, openIdx + MAX_INLINE_SCAN);
  for (let i = openIdx; i < limit; i++) {
    if (--state.budget <= 0) return -1;
    const ch = src[i];
    if (ch === '\\' && i + 1 < limit) {
      i++;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function boundedIndexOf(
  src: string,
  needle: string,
  from: number,
  state: InlineScanState,
): number {
  if (state.budget <= 0) return -1;
  const limit = Math.min(src.length, from + MAX_INLINE_SCAN);
  const idx = src.indexOf(needle, from);
  const scanned = idx === -1 ? limit - from : Math.min(idx - from, limit - from);
  state.budget -= Math.max(1, scanned);
  if (idx === -1 || idx >= limit) return -1;
  return idx;
}

export function parseInlines(
  src: string,
  depth = 0,
  inLink = false,
  state?: InlineScanState,
): InlineNode[] {
  const out: InlineNode[] = [];
  if (!src) return out;
  if (depth >= MAX_NESTING_DEPTH) {
    out.push({ kind: 'text', value: src });
    return out;
  }

  const scan = state ?? createScanState(src.length);
  let i = 0;
  const len = src.length;

  while (i < len) {
    if (scan.budget <= 0) {
      pushText(out, src.slice(i));
      break;
    }
    const ch = src[i];

    // Backslash escape for Markdown punctuation
    if (ch === '\\' && i + 1 < len && '\\`*_{}[]()#+-.!|~>'.includes(src[i + 1])) {
      pushText(out, src[i + 1]);
      i += 2;
      continue;
    }

    // Inline code span: `...` or ``...``
    if (ch === '`') {
      let tickCount = 1;
      while (i + tickCount < len && src[i + tickCount] === '`') tickCount++;
      const delimiter = src.slice(i, i + tickCount);
      const end = boundedIndexOf(src, delimiter, i + tickCount, scan);
      if (end !== -1) {
        const inner = src.slice(i + tickCount, end).trim();
        out.push({ kind: 'code', value: inner });
        i = end + tickCount;
        continue;
      }
      pushText(out, delimiter);
      i += tickCount;
      continue;
    }

    // Image syntax ![alt](url) -> NEVER render <img> (strict CSP / zero tracking pixels)
    if (ch === '!' && i + 1 < len && src[i + 1] === '[') {
      const closeBracket = findMatchingBracket(src, i + 1, scan);
      if (closeBracket !== -1 && src[closeBracket + 1] === '(') {
        const closeParen = findMatchingParen(src, closeBracket + 1, scan);
        if (closeParen !== -1) {
          const alt = src.slice(i + 2, closeBracket).trim();
          pushText(out, alt ? `[Image: ${alt}]` : '[Image]');
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Link syntax [label](url)
    if (ch === '[') {
      const closeBracket = findMatchingBracket(src, i, scan);
      if (closeBracket !== -1 && src[closeBracket + 1] === '(') {
        const closeParen = findMatchingParen(src, closeBracket + 1, scan);
        if (closeParen !== -1) {
          const label = src.slice(i + 1, closeBracket);
          let rawHref = src.slice(closeBracket + 2, closeParen).trim();
          if (rawHref.startsWith('<') && rawHref.includes('>')) {
            rawHref = rawHref.slice(1, rawHref.indexOf('>'));
          } else {
            const wsIdx = rawHref.search(/\s/);
            if (wsIdx !== -1) rawHref = rawHref.slice(0, wsIdx);
          }
          const safeLink = inLink ? null : sanitizeLink(rawHref);
          const children = parseInlines(label || rawHref, depth + 1, true, scan);
          if (safeLink) {
            out.push({
              kind: 'link',
              href: safeLink.href,
              internal: safeLink.internal,
              children,
            });
          } else {
            for (const c of children) out.push(c);
          }
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Autolink <https://...> or <mailto:...>
    if (ch === '<' && !inLink) {
      const close = boundedIndexOf(src, '>', i + 1, scan);
      if (close !== -1 && close - i <= 512) {
        const candidate = src.slice(i + 1, close);
        if (!candidate.includes(' ') && !candidate.includes('\n')) {
          const safeLink = sanitizeLink(candidate);
          if (safeLink) {
            out.push({
              kind: 'link',
              href: safeLink.href,
              internal: safeLink.internal,
              children: [{ kind: 'text', value: candidate }],
            });
            i = close + 1;
            continue;
          }
        }
      }
    }

    // Strong: **...** or __...__
    if (ch === '*' && src[i + 1] === '*' && !scan.noCloseStar2) {
      const end = boundedIndexOf(src, '**', i + 2, scan);
      if (end !== -1 && end > i + 2) {
        const inner = src.slice(i + 2, end);
        out.push({
          kind: 'strong',
          children: parseInlines(inner, depth + 1, inLink, scan),
        });
        i = end + 2;
        continue;
      }
      if (end === -1 && i + 2 + MAX_INLINE_SCAN >= len) {
        scan.noCloseStar2 = true;
      }
    }

    if (ch === '_' && src[i + 1] === '_' && !scan.noCloseUnder2) {
      const end = boundedIndexOf(src, '__', i + 2, scan);
      if (end !== -1 && end > i + 2) {
        const inner = src.slice(i + 2, end);
        out.push({
          kind: 'strong',
          children: parseInlines(inner, depth + 1, inLink, scan),
        });
        i = end + 2;
        continue;
      }
      if (end === -1 && i + 2 + MAX_INLINE_SCAN >= len) {
        scan.noCloseUnder2 = true;
      }
    }

    // Strikethrough: ~~...~~
    if (ch === '~' && src[i + 1] === '~' && !scan.noCloseStrike) {
      const end = boundedIndexOf(src, '~~', i + 2, scan);
      if (end !== -1 && end > i + 2) {
        const inner = src.slice(i + 2, end);
        out.push({
          kind: 'strike',
          children: parseInlines(inner, depth + 1, inLink, scan),
        });
        i = end + 2;
        continue;
      }
      if (end === -1 && i + 2 + MAX_INLINE_SCAN >= len) {
        scan.noCloseStrike = true;
      }
    }

    // Emphasis: *...* or _..._ (avoid mid-word underscores like foo_bar_baz)
    if (
      (ch === '*' && !scan.noCloseStar) ||
      (ch === '_' &&
        !scan.noCloseUnder &&
        (i === 0 || !/[A-Za-z0-9]/.test(src[i - 1])))
    ) {
      const nextChar = src[i + 1];
      if (nextChar && nextChar !== ' ' && nextChar !== ch) {
        const limit = Math.min(len, i + 1 + MAX_INLINE_SCAN);
        let end = i + 1;
        while (end < limit && scan.budget > 0) {
          scan.budget--;
          if (src[end] === '\\') {
            end += 2;
            continue;
          }
          if (
            src[end] === ch &&
            src[end - 1] !== ' ' &&
            (ch === '*' || end + 1 >= len || !/[A-Za-z0-9]/.test(src[end + 1]))
          ) {
            break;
          }
          end++;
        }
        if (end < limit && src[end] === ch) {
          const inner = src.slice(i + 1, end);
          out.push({
            kind: 'em',
            children: parseInlines(inner, depth + 1, inLink, scan),
          });
          i = end + 1;
          continue;
        }
        if (limit === len) {
          if (ch === '*') scan.noCloseStar = true;
          else scan.noCloseUnder = true;
        }
      }
    }

    // Bare https:// or http:// URL
    if (
      !inLink &&
      (ch === 'h' || ch === 'H') &&
      (src.slice(i, i + 8).toLowerCase() === 'https://' ||
        src.slice(i, i + 7).toLowerCase() === 'http://') &&
      (i === 0 || /[\s([{"']/.test(src[i - 1]))
    ) {
      let end = i;
      while (end < len && !/[\s<>\]"']/.test(src[end])) end++;
      while (end > i && /[.,;:!?)}\]]/.test(src[end - 1])) end--;
      const candidate = src.slice(i, end);
      const safeLink = sanitizeLink(candidate);
      if (safeLink) {
        out.push({
          kind: 'link',
          href: safeLink.href,
          internal: safeLink.internal,
          children: [{ kind: 'text', value: candidate }],
        });
        i = end;
        continue;
      }
    }

    pushText(out, ch);
    i++;
  }

  return out;
}

function isHorizontalRule(line: string): boolean {
  const t = line.trim();
  if (t.length < 3) return false;
  const ch = t[0];
  if (ch !== '-' && ch !== '*' && ch !== '_') return false;
  let count = 0;
  for (let i = 0; i < t.length; i++) {
    if (t[i] === ch) count++;
    else if (t[i] !== ' ' && t[i] !== '\t') return false;
  }
  return count >= 3;
}

function matchHeading(line: string): { level: 1 | 2 | 3 | 4 | 5 | 6; text: string } | null {
  let i = 0;
  while (i < line.length && line[i] === ' ' && i < 3) i++;
  let hashes = 0;
  while (i + hashes < line.length && line[i + hashes] === '#' && hashes < 7) hashes++;
  if (hashes < 1 || hashes > 6) return null;
  if (i + hashes < line.length && line[i + hashes] !== ' ' && line[i + hashes] !== '\t') {
    return null;
  }
  const text = line.slice(i + hashes).trim().replace(/\s+#+$/, '');
  return { level: hashes as 1 | 2 | 3 | 4 | 5 | 6, text };
}

function matchFence(line: string): { marker: string; lang: string } | null {
  const t = line.trimStart();
  if (t.startsWith('```') || t.startsWith('~~~')) {
    const ch = t[0];
    let n = 3;
    while (n < t.length && t[n] === ch) n++;
    const lang = t.slice(n).trim().split(/\s+/)[0] ?? '';
    return { marker: ch.repeat(n), lang };
  }
  return null;
}

function matchListLine(
  line: string,
): { indent: number; ordered: boolean; content: string } | null {
  let indent = 0;
  while (indent < line.length && (line[indent] === ' ' || line[indent] === '\t')) {
    indent += line[indent] === '\t' ? 2 : 1;
  }
  const rest = line.slice(indent);
  if (
    (rest.startsWith('- ') || rest.startsWith('* ') || rest.startsWith('+ ')) &&
    !isHorizontalRule(line)
  ) {
    return { indent, ordered: false, content: rest.slice(2) };
  }
  let digits = 0;
  while (digits < rest.length && digits < 6 && rest[digits] >= '0' && rest[digits] <= '9') {
    digits++;
  }
  if (
    digits > 0 &&
    digits + 1 < rest.length &&
    (rest[digits] === '.' || rest[digits] === ')') &&
    rest[digits + 1] === ' '
  ) {
    return { indent, ordered: true, content: rest.slice(digits + 2) };
  }
  return null;
}

function splitTableRow(line: string): string[] {
  let t = line.trim();
  if (t.startsWith('|')) t = t.slice(1);
  if (t.endsWith('|')) t = t.slice(0, -1);
  const cells: string[] = [];
  let cur = '';
  for (let i = 0; i < t.length; i++) {
    if (t[i] === '\\' && t[i + 1] === '|') {
      cur += '|';
      i++;
    } else if (t[i] === '|') {
      cells.push(cur.trim());
      cur = '';
    } else {
      cur += t[i];
    }
  }
  cells.push(cur.trim());
  return cells;
}

function isTableSeparator(line: string): boolean {
  if (!line.includes('|')) return false;
  const cells = splitTableRow(line);
  if (cells.length === 0) return false;
  return cells.every((c) => /^:?-{3,}:?$/.test(c));
}

function isBlockStarter(lines: string[], idx: number): boolean {
  const line = lines[idx];
  if (!line.trim()) return true;
  if (matchFence(line)) return true;
  if (matchHeading(line)) return true;
  if (isHorizontalRule(line)) return true;
  if (line.trimStart().startsWith('>')) return true;
  if (matchListLine(line)) return true;
  if (
    line.includes('|') &&
    idx + 1 < lines.length &&
    isTableSeparator(lines[idx + 1])
  ) {
    return true;
  }
  return false;
}

interface HeadingCollector {
  nextId: number;
  headings: HeadingEntry[];
}

function parseBlocks(
  lines: string[],
  depth: number,
  collector: HeadingCollector,
): BlockNode[] {
  const blocks: BlockNode[] = [];
  let i = 0;
  const n = lines.length;

  while (i < n) {
    const line = lines[i];

    // Blank line
    if (!line.trim()) {
      i++;
      continue;
    }

    // Fenced code block
    const fence = matchFence(line);
    if (fence) {
      const codeLines: string[] = [];
      i++;
      while (i < n) {
        const curTrim = lines[i].trim();
        if (
          curTrim.startsWith(fence.marker) &&
          curTrim.replaceAll(fence.marker[0], '').trim() === ''
        ) {
          i++;
          break;
        }
        codeLines.push(lines[i]);
        i++;
      }
      blocks.push({ kind: 'code', lang: fence.lang, code: codeLines.join('\n') });
      continue;
    }

    // Heading
    const heading = matchHeading(line);
    if (heading) {
      const inlines = parseInlines(heading.text);
      const id = `h-${collector.nextId++}`;
      if (depth === 0 && heading.level <= 3) {
        const plain = flattenInlineText(inlines).trim() || heading.text;
        collector.headings.push({ id, level: heading.level, text: plain });
      }
      blocks.push({
        kind: 'heading',
        id,
        level: heading.level,
        inlines,
      });
      i++;
      continue;
    }

    // Horizontal rule
    if (isHorizontalRule(line)) {
      blocks.push({ kind: 'hr' });
      i++;
      continue;
    }

    // Pipe table
    if (line.includes('|') && i + 1 < n && isTableSeparator(lines[i + 1])) {
      const headerCells = splitTableRow(line);
      const colCount = headerCells.length;
      const headers = headerCells.map((c) => parseInlines(c));
      const rows: InlineNode[][][] = [];
      i += 2;
      while (i < n && lines[i].trim() && lines[i].includes('|')) {
        const rawRow = splitTableRow(lines[i]);
        const normalized: InlineNode[][] = [];
        for (let c = 0; c < colCount; c++) {
          normalized.push(parseInlines(rawRow[c] ?? ''));
        }
        rows.push(normalized);
        i++;
      }
      blocks.push({ kind: 'table', headers, rows });
      continue;
    }

    // Blockquote
    if (line.trimStart().startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < n && lines[i].trimStart().startsWith('>')) {
        const stripped = lines[i].trimStart().slice(1);
        quoteLines.push(stripped.startsWith(' ') ? stripped.slice(1) : stripped);
        i++;
      }
      if (depth < MAX_NESTING_DEPTH) {
        blocks.push({
          kind: 'blockquote',
          blocks: parseBlocks(quoteLines, depth + 1, collector),
        });
      } else {
        blocks.push({
          kind: 'paragraph',
          inlines: parseInlines(quoteLines.join(' ')),
        });
      }
      continue;
    }

    // List (unordered / ordered with bounded nesting)
    const firstList = matchListLine(line);
    if (firstList) {
      const baseIndent = firstList.indent;
      const ordered = firstList.ordered;
      const items: ListItemNode[] = [];

      while (i < n) {
        const cur = matchListLine(lines[i]);
        if (!cur || cur.indent !== baseIndent || cur.ordered !== ordered) break;

        const textParts = [cur.content];
        const nestedLines: string[] = [];
        i++;

        while (i < n) {
          const nextLine = lines[i];
          if (!nextLine.trim()) {
            if (i + 1 < n) {
              const afterBlank = matchListLine(lines[i + 1]);
              if (afterBlank && afterBlank.indent >= baseIndent) {
                i++;
                break;
              }
            }
            break;
          }
          const nextList = matchListLine(nextLine);
          if (nextList && nextList.indent === baseIndent) break;
          if (nextList && nextList.indent > baseIndent) {
            nestedLines.push(nextLine.slice(Math.min(nextLine.length, baseIndent + 2)));
            i++;
            continue;
          }
          let ws = 0;
          while (ws < nextLine.length && (nextLine[ws] === ' ' || nextLine[ws] === '\t')) ws++;
          if (ws > baseIndent) {
            textParts.push(nextLine.trim());
            i++;
            continue;
          }
          break;
        }

        const children =
          nestedLines.length > 0 && depth < MAX_NESTING_DEPTH
            ? parseBlocks(nestedLines, depth + 1, collector)
            : [];
        items.push({
          inlines: parseInlines(textParts.join(' ')),
          children,
        });
      }

      blocks.push({ kind: 'list', ordered, items });
      continue;
    }

    // Paragraph (coalesce contiguous non-block-starter lines)
    const paraLines: string[] = [line.trim()];
    i++;
    while (i < n && !isBlockStarter(lines, i)) {
      paraLines.push(lines[i].trim());
      i++;
    }
    blocks.push({
      kind: 'paragraph',
      inlines: parseInlines(paraLines.join(' ')),
    });
  }

  return blocks;
}

export function parseMarkdown(markdown: string): ParsedMarkdown {
  if (!markdown) return { blocks: [], headings: [] };
  const bounded =
    markdown.length > MAX_PARSE_CHARS ? markdown.slice(0, MAX_PARSE_CHARS) : markdown;
  const normalized = bounded.replace(/\r\n?/g, '\n');
  const collector: HeadingCollector = { nextId: 0, headings: [] };
  const blocks = parseBlocks(normalized.split('\n'), 0, collector);
  return { blocks, headings: collector.headings };
}

export function groupBlocksIntoSections(blocks: BlockNode[]): MarkdownSection[] {
  const sections: MarkdownSection[] = [];
  let currentTop: MarkdownSection | null = null;
  let currentSub: MarkdownSection | null = null;
  let anonIdx = 0;

  function ensureAnonSection(): MarkdownSection {
    if (!currentTop || currentTop.heading !== null) {
      currentTop = {
        id: `sec-${anonIdx++}`,
        heading: null,
        parentId: null,
        blocks: [],
        subsections: [],
      };
      currentSub = null;
      sections.push(currentTop);
    }
    return currentTop;
  }

  for (const block of blocks) {
    if (block.kind === 'heading' && block.level === 1) {
      currentTop = {
        id: `sec-${anonIdx++}`,
        heading: null,
        parentId: null,
        blocks: [block],
        subsections: [],
      };
      currentSub = null;
      sections.push(currentTop);
      continue;
    }

    if (block.kind === 'heading' && block.level === 2) {
      currentTop = {
        id: block.id,
        heading: block,
        parentId: null,
        blocks: [],
        subsections: [],
      };
      currentSub = null;
      sections.push(currentTop);
      continue;
    }

    if (block.kind === 'heading' && block.level === 3) {
      if (currentTop && currentTop.heading && currentTop.heading.level === 2) {
        currentSub = {
          id: block.id,
          heading: block,
          parentId: currentTop.id,
          blocks: [],
          subsections: [],
        };
        currentTop.subsections.push(currentSub);
      } else {
        currentTop = {
          id: block.id,
          heading: block,
          parentId: null,
          blocks: [],
          subsections: [],
        };
        currentSub = null;
        sections.push(currentTop);
      }
      continue;
    }

    if (currentSub) {
      currentSub.blocks.push(block);
    } else if (currentTop) {
      currentTop.blocks.push(block);
    } else {
      ensureAnonSection().blocks.push(block);
    }
  }

  return sections;
}

export function collectCollapsibleSectionIds(sections: MarkdownSection[]): string[] {
  const ids: string[] = [];
  for (const sec of sections) {
    if (sec.heading) ids.push(sec.id);
    for (const sub of sec.subsections) {
      if (sub.heading) ids.push(sub.id);
    }
  }
  return ids;
}

export function buildHeadingAncestors(sections: MarkdownSection[]): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const sec of sections) {
    const secAncestors = sec.heading ? [sec.id] : [];
    if (sec.heading) {
      map.set(sec.heading.id, [sec.id]);
    }
    for (const blk of sec.blocks) {
      if (blk.kind === 'heading') {
        map.set(blk.id, secAncestors);
      }
    }
    for (const sub of sec.subsections) {
      const subAncestors = sub.parentId ? [sub.parentId, sub.id] : [sub.id];
      if (sub.heading) {
        map.set(sub.heading.id, subAncestors);
      }
      for (const blk of sub.blocks) {
        if (blk.kind === 'heading') {
          map.set(blk.id, subAncestors);
        }
      }
    }
  }
  return map;
}

interface FindAnnotatorState {
  needle: string;
  count: number;
  capped: boolean;
  matchSectionIds: string[][];
}

function splitLinearMatches(
  text: string,
  sectionPath: string[],
  state: FindAnnotatorState,
): FindSegment[] | undefined {
  if (!text || state.capped) return undefined;
  const lower = text.toLowerCase();
  const nLen = state.needle.length;
  let pos = 0;
  let firstIdx = lower.indexOf(state.needle, 0);
  if (firstIdx === -1) return undefined;

  const segments: FindSegment[] = [];
  while (firstIdx !== -1) {
    if (state.count >= MAX_FIND_MATCHES) {
      state.capped = true;
      break;
    }
    if (firstIdx > pos) {
      segments.push({ text: text.slice(pos, firstIdx), matchIdx: null });
    }
    const idx = state.count++;
    state.matchSectionIds.push(sectionPath);
    segments.push({ text: text.slice(firstIdx, firstIdx + nLen), matchIdx: idx });
    pos = firstIdx + nLen;
    firstIdx = lower.indexOf(state.needle, pos);
  }
  if (pos < text.length) {
    segments.push({ text: text.slice(pos), matchIdx: null });
  }
  return segments;
}

function annotateInlines(
  nodes: InlineNode[],
  sectionPath: string[],
  state: FindAnnotatorState,
): InlineNode[] {
  return nodes.map((node) => {
    if (node.kind === 'text' || node.kind === 'code') {
      const segments = splitLinearMatches(node.value, sectionPath, state);
      return segments ? { ...node, segments } : node;
    }
    return {
      ...node,
      children: annotateInlines(node.children, sectionPath, state),
    };
  });
}

function annotateBlocks(
  blocks: BlockNode[],
  sectionPath: string[],
  state: FindAnnotatorState,
): BlockNode[] {
  return blocks.map((block) => {
    switch (block.kind) {
      case 'heading':
        return {
          ...block,
          inlines: annotateInlines(block.inlines, sectionPath, state),
        };
      case 'paragraph':
        return {
          ...block,
          inlines: annotateInlines(block.inlines, sectionPath, state),
        };
      case 'blockquote':
        return {
          ...block,
          blocks: annotateBlocks(block.blocks, sectionPath, state),
        };
      case 'list':
        return {
          ...block,
          items: block.items.map((item) => ({
            inlines: annotateInlines(item.inlines, sectionPath, state),
            children: annotateBlocks(item.children, sectionPath, state),
          })),
        };
      case 'code': {
        const segments = splitLinearMatches(block.code, sectionPath, state);
        return segments ? { ...block, segments } : block;
      }
      case 'table':
        return {
          ...block,
          headers: block.headers.map((cell) =>
            annotateInlines(cell, sectionPath, state),
          ),
          rows: block.rows.map((row) =>
            row.map((cell) => annotateInlines(cell, sectionPath, state)),
          ),
        };
      case 'hr':
        return block;
    }
  });
}

export function annotateFindMatches(
  sections: MarkdownSection[],
  rawQuery: string,
): AnnotatedSectionsResult {
  const trimmed = rawQuery.trim().slice(0, MAX_FIND_QUERY_LEN);
  if (!trimmed) {
    return {
      sections,
      totalMatches: 0,
      matchesCapped: false,
      matchSectionIds: [],
    };
  }

  const state: FindAnnotatorState = {
    needle: trimmed.toLowerCase(),
    count: 0,
    capped: false,
    matchSectionIds: [],
  };

  const annotated = sections.map((sec) => {
    const secPath = sec.heading ? [sec.id] : [];
    const heading = sec.heading
      ? {
          ...sec.heading,
          inlines: annotateInlines(sec.heading.inlines, secPath, state),
        }
      : null;
    const blocks = annotateBlocks(sec.blocks, secPath, state);
    const subsections = sec.subsections.map((sub) => {
      const subPath = sub.parentId ? [sub.parentId, sub.id] : [sub.id];
      const subHeading = sub.heading
        ? {
            ...sub.heading,
            inlines: annotateInlines(sub.heading.inlines, subPath, state),
          }
        : null;
      return {
        ...sub,
        heading: subHeading,
        blocks: annotateBlocks(sub.blocks, subPath, state),
      };
    });
    return { ...sec, heading, blocks, subsections };
  });

  return {
    sections: annotated,
    totalMatches: state.count,
    matchesCapped: state.capped,
    matchSectionIds: state.matchSectionIds,
  };
}
