export interface EmailEnvelope {
  from: string | null;
  to: string | null;
  cc: string | null;
  replyTo: string | null;
  date: string | null;
  subject: string | null;
  source: string | null;
  sourceId: string | null;
  account: string | null;
  folder: string | null;
  messageId: string | null;
  inReplyTo: string | null;
  references: string | null;
}

export interface ParsedEmailBody {
  envelope: EmailEnvelope | null;
  body: string;
}

const KNOWN_KEYS = new Set([
  'source',
  'source-id',
  'account',
  'from',
  'reply-to',
  'to',
  'cc',
  'date',
  'subject',
  'folder',
  'message-id',
  'in-reply-to',
  'references',
  'attachments',
]);

function stripTicks(raw: string): string {
  const t = raw.trim();
  if (t.length >= 2 && t.startsWith('`') && t.endsWith('`')) {
    return t.slice(1, -1).trim();
  }
  return t;
}

function matchMetaLine(line: string): { key: string; value: string } | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith('- **')) return null;
  const closeIdx = trimmed.indexOf(':**', 4);
  if (closeIdx === -1) return null;
  const key = trimmed.slice(4, closeIdx).trim().toLowerCase();
  if (!KNOWN_KEYS.has(key)) return null;
  const value = trimmed.slice(closeIdx + 3).trim();
  return { key, value };
}

export function formatEmailDate(raw: string | null): string | null {
  if (!raw) return null;
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: d.getFullYear() === new Date().getFullYear() ? undefined : 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

export function extractEmailEnvelope(
  rawBody: string,
  externalKey: string | null,
): ParsedEmailBody {
  if (!rawBody) return { envelope: null, body: '' };
  const normalized = rawBody.replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  const isEmailKey = externalKey?.startsWith('email:') ?? false;

  let idx = 0;
  while (idx < lines.length && (lines[idx] ?? '').trim() === '') idx++;

  // Skip optional auto-generated lead line ("Email from ... - ...") when followed by metadata bullets
  let leadEnd = idx;
  const leadCandidate = lines[idx];
  if (leadCandidate !== undefined && !matchMetaLine(leadCandidate)) {
    const firstLine = leadCandidate.trim();
    const looksAutoLead =
      firstLine.startsWith('Email from ') ||
      (isEmailKey && firstLine.length <= 240);
    if (looksAutoLead) {
      let probe = idx + 1;
      while (probe < lines.length && (lines[probe] ?? '').trim() === '') probe++;
      const probedLine = lines[probe];
      if (probedLine !== undefined && matchMetaLine(probedLine)) {
        leadEnd = probe;
      }
    }
  }

  // Parse contiguous metadata bullets
  let cursor = leadEnd;
  const fields = new Map<string, string>();
  let matchedCount = 0;

  while (cursor < lines.length) {
    const curLine = lines[cursor];
    if (curLine === undefined) break;
    const m = matchMetaLine(curLine);
    if (!m) break;
    fields.set(m.key, m.value);
    matchedCount++;
    cursor++;
  }

  const hasFrom = fields.has('from');
  if (matchedCount === 0 || (!hasFrom && !(isEmailKey && matchedCount >= 2))) {
    return { envelope: null, body: rawBody };
  }

  // Consume trailing blank lines and optional "---" rule separating envelope from message body
  while (cursor < lines.length && (lines[cursor] ?? '').trim() === '') cursor++;
  const sepLine = lines[cursor];
  if (sepLine !== undefined && /^-{3,}$/.test(sepLine.trim())) {
    cursor++;
    while (cursor < lines.length && (lines[cursor] ?? '').trim() === '') cursor++;
  }

  let source: string | null = null;
  let folder: string | null = fields.has('folder')
    ? stripTicks(fields.get('folder') ?? '')
    : null;

  const rawSource = fields.get('source');
  if (rawSource) {
    const m = /^(.*?)\s*\(`([^`]+)`\)\s*$/.exec(rawSource);
    if (m) {
      source = (m[1] ?? '').trim() || null;
      if (!folder) folder = (m[2] ?? '').trim() || null;
    } else {
      source = stripTicks(rawSource) || null;
    }
  }

  const envelope: EmailEnvelope = {
    from: fields.get('from') ?? null,
    to: fields.get('to') ?? null,
    cc: fields.get('cc') ?? null,
    replyTo: fields.get('reply-to') ?? null,
    date: fields.get('date') ?? null,
    subject: fields.get('subject') ?? null,
    source,
    sourceId: fields.has('source-id') ? stripTicks(fields.get('source-id') ?? '') : null,
    account: fields.has('account') ? stripTicks(fields.get('account') ?? '') : null,
    folder,
    messageId: fields.has('message-id') ? stripTicks(fields.get('message-id') ?? '') : null,
    inReplyTo: fields.has('in-reply-to') ? stripTicks(fields.get('in-reply-to') ?? '') : null,
    references: fields.has('references') ? stripTicks(fields.get('references') ?? '') : null,
  };

  // Preserve custom intro line if it wasn't the auto-generated "Email from ..." header
  const remaining = lines.slice(cursor).join('\n').trimStart();
  const leadTrimmed = (leadCandidate ?? '').trim();
  const keptLead =
    leadEnd > idx && !leadTrimmed.startsWith('Email from ')
      ? `${leadTrimmed}\n\n${remaining}`.trim()
      : remaining;

  return { envelope, body: keptLead };
}
