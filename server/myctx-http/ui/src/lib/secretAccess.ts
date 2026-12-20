export type Approval = {
  file_id?: string | null;
  id: string;
  document_id: string;
  title: string | null;
  space: string | null;
  key: string;
  issuer: string;
  client_id: string;
  connection_id: string;
  agent_id: string;
  access_agent_id?: string;
  field_id: string;
  reported_name?: string;
  default_name?: string | null;
  custom_name?: string | null;
  can_remember: boolean;
  nested: boolean | null;
  available: boolean;
  decision: 'pending' | 'once' | 'always';
  requested_at: string;
  granted_at: string | null;
  expires_at: string | null;
};

// Pending requests and unused one-time grants have a fixed expiry.
// Round up the smallest displayed unit so we never understate access.
export function timeLeft(value: string, now: number) {
  const ms = Date.parse(value) - now;
  if (!Number.isFinite(ms) || ms <= 0) return null;
  if (ms < 60000) return 'less than a minute';
  const minutes = Math.ceil(ms / 60000);
  const count = (n: number, unit: string) => n + ' ' + unit + (n === 1 ? '' : 's');
  if (minutes < 60) return count(minutes, 'minute');
  if (minutes < 1440) {
    return count(Math.floor(minutes / 60), 'hour') + (minutes % 60 ? ' ' + minutes % 60 + ' min' : '');
  }
  const hours = Math.ceil(minutes / 60);
  return count(Math.floor(hours / 24), 'day') + (hours % 24 ? ' ' + hours % 24 + ' hr' : '');
}

export function deadline(value: string) {
  return new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
}

// Friendly labels are for display only. Never group or authorize by name.
export function displayName(row: Approval) {
  switch (row.reported_name?.toLowerCase()) {
    case 'pi': return 'Pi';
    case 'codex-mcp-client': return 'Codex';
    default: return row.reported_name;
  }
}

export function agentLabel(row: Approval, name = displayName(row) ?? '') {
  if (row.custom_name) return row.custom_name;
  if (row.default_name) return row.default_name;
  if (name) return name;
  if (row.client_id === 'external-as') return 'Unknown app';
  return row.client_id.startsWith('dyn$') ? 'Registered app' : row.client_id;
}

// Preserve significant whitespace and control characters in unusual keys.
export function fieldLabel(key: string) {
  return /^[\p{L}\p{N}_.-]+$/u.test(key) ? key : JSON.stringify(key);
}

// Unidentified clients share account limits. Their approvals still belong to
// distinct agent IDs, which are used by all decisions and revocations.
export function accessAgentId(row: Approval) {
  return row.access_agent_id ?? row.agent_id;
}

export function secretLabel(row: Approval) {
  return row.file_id ? 'File: ' + fieldLabel(row.key) : fieldLabel(row.key);
}

export function relatedAccess(rows: Approval[], byAgent: boolean) {
  const related = new Map<string, Approval>();
  for (const row of rows) {
    if (row.decision === 'pending') continue;
    const id = byAgent ? row.field_id : row.agent_id;
    if (!related.has(id)) related.set(id, row);
  }
  return [...related.values()];
}

function matches(row: Approval, query: string) {
  return !query || [row.title, row.space, row.key, row.issuer, row.reported_name, row.client_id, row.default_name, agentLabel(row), row.document_id]
    .some((value) => value?.toLowerCase().includes(query));
}

export function accessGroups(rows: Approval[], directory: 'agents' | 'fields') {
  const groups = new Map<string, Approval[]>();
  for (const row of rows) {
    if (directory === 'fields' && row.decision === 'pending') continue;
    const id = directory === 'agents' ? accessAgentId(row) : row.field_id;
    const group = groups.get(id);
    if (group) group.push(row);
    else groups.set(id, [row]);
  }
  return Array.from(groups, ([id, members]) => {
    // A label from one sign-in must never identify a different sign-in.
    const name = displayName(members[0]!);
    const reportedName = members.every((row) => displayName(row) === name) ? name : undefined;
    const pending = members.filter((r) => r.decision === 'pending').length;
    return {
      id, reportedName, label: agentLabel(members[0]!, reportedName ?? ''),
      rows: members, first: members[0]!, pending, granted: members.length - pending,
      related: relatedAccess(members, directory === 'agents'),
    };
  });
}

export function searchGroups(groups: ReturnType<typeof accessGroups>, search: string) {
  const query = search.trim().toLowerCase();
  return groups.filter((group) => group.rows.some((row) => matches(row, query)));
}

export function grantView(rows: Approval[], connection: string, search: string) {
  const active = rows.filter((row) => row.decision !== 'pending');
  const selected = active.filter((row) => !connection || row.connection_id === connection);
  const query = search.trim().toLowerCase();
  const visible = selected.filter((row) => matches(row, query));
  // Revocation uses the exact grant identity, even when apps share document limits.
  const sameAgent = selected.every(row => row.agent_id === selected[0]?.agent_id);
  return { selected, visible, sameAgent };
}

// A background tab can outlive an approval. Prune at the next expiry.
export function expireApprovals(rows: Approval[], update: (live: Approval[]) => void) {
  const first = rows.reduce((min, row) =>
    row.expires_at === null ? min : Math.min(min, Date.parse(row.expires_at)), Infinity);
  if (!Number.isFinite(first)) return;
  const timer = setTimeout(() => {
    update(rows.filter((r) => r.expires_at === null || Date.parse(r.expires_at) > Date.now()));
  }, Math.min(2147483647, Math.max(0, first - Date.now() + 1)));
  return () => clearTimeout(timer);
}
