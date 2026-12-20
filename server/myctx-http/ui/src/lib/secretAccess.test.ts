import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { accessGroups, agentLabel, displayName, fieldLabel, secretLabel, expireApprovals, grantView, searchGroups, timeLeft, type Approval } from './secretAccess.ts';

const first: Approval = {
  id: '1', agent_id: 'agent-1', field_id: 'field-1', reported_name: 'Pi', document_id: 'home', title: 'Home Wi-Fi', space: 'Household',
  key: 'wifi_password', client_id: 'demo-app', issuer: 'https://login.example',
  connection_id: '12345678first', can_remember: true, nested: false,
  granted_at: null, requested_at: '2026-12-18T19:00:00Z', decision: 'always', expires_at: null, available: true,
};
const rows: Approval[] = [
  first,
  { ...first, id: '2', field_id: 'field-2', key: 'router_pin', decision: 'once', expires_at: '2030-01-01T00:00:00Z' },
  { ...first, id: '3', connection_id: '87654321second' },
  { ...first, id: '4', decision: 'pending', expires_at: '2030-01-01T00:00:00Z' },
];

describe('secret access management', () => {
  it('separates grants for a field and file with the same name', () => {
    const file = { ...first, file_id: 'attachment', field_id: 'file-grant', id: 'file' };
    assert.equal(secretLabel(file), 'File: wifi_password');
    assert.equal(secretLabel(first), 'wifi_password');
    assert.equal(accessGroups([file, first], 'fields').length, 2);
  });
  it('shows friendly MCP names without merging clients or losing searchable IDs', () => {
    const pi = { ...first, reported_name: 'pi' };
    const codex = { ...first, reported_name: 'codex-mcp-client' };
    assert.equal(displayName(pi), 'Pi');
    assert.equal(displayName(codex), 'Codex');
    assert.equal(displayName({ ...first, reported_name: 'My Tool' }), 'My Tool');
    assert.equal(displayName({ ...first, reported_name: undefined }), undefined);
    const groups = accessGroups([pi, { ...pi, client_id: 'other', agent_id: 'other' }], 'agents');
    assert.equal(groups.length, 2);
    assert.equal(groups[0]!.reportedName, 'Pi');
    assert.deepEqual(searchGroups(groups, 'demo-app'), [groups[0]]);
    assert.deepEqual(grantView([codex], '', 'codex-mcp-client').visible, [codex]);
  });

  it('uses saved names across views and keeps each registration searchable by default', () => {
    const laptop = { ...first, default_name: 'Pi', custom_name: 'Laptop' };
    const cloud = { ...first, agent_id: 'agent-2', default_name: 'Pi 2', custom_name: 'Cloud' };
    const agents = accessGroups([laptop, cloud], 'agents');
    assert.deepEqual(agents.map((g) => g.label), ['Laptop', 'Cloud']);
    assert.deepEqual(searchGroups(agents, 'pi 2'), [agents[1]]);
    assert.deepEqual(searchGroups(agents, 'cloud'), [agents[1]]);
    const fields = accessGroups([laptop, cloud], 'fields');
    assert.deepEqual(fields[0]!.related.map((r) => agentLabel(r)), ['Laptop', 'Cloud']);
    assert.equal(agentLabel({ ...cloud, custom_name: null }), 'Pi 2');
  });

  it('groups tokens by agent and keeps unknown apps separate', () => {
    const groups = accessGroups([
      ...rows,
      { ...first, agent_id: 'agent-2', issuer: 'https://other.example', decision: 'pending', expires_at: '2030-01-01T00:00:00Z' },
      { ...first, agent_id: 'unknown-1', client_id: 'external-as' },
      { ...rows[2]!, agent_id: 'unknown-2', client_id: 'external-as' },
    ], 'agents');
    assert.equal(groups.length, 4);
    assert.deepEqual(groups[0]!.related.map((r) => r.key), ['wifi_password', 'router_pin']);
    assert.equal(groups[0]!.granted, 3);
    assert.equal(groups[0]!.pending, 1);
    assert.equal(groups[1]!.granted, 0);
    assert.deepEqual(searchGroups(groups, ' Router_PIN '), [groups[0]]);
  });

  it('keeps token-bound grants distinct under shared document limits', () => {
    const a = { ...rows[1]!, agent_id: 'unknown-1', access_agent_id: 'shared', client_id: 'external-as', can_remember: false };
    const b = { ...a, id: '5', agent_id: 'unknown-2', connection_id: 'other' };
    const groups = accessGroups([a, b], 'agents');
    assert.deepEqual(groups.map(group => group.id), ['shared']);
    assert.equal(grantView(groups[0]!.rows, '', '').sameAgent, false);
    assert.deepEqual(grantView(groups[0]!.rows, 'other', '').selected, [b]);
    assert.equal(accessGroups([a, b], 'fields')[0]!.related.length, 2);
  });

  it('lists only granted fields and keeps same-named fields on different records separate', () => {
    const groups = accessGroups([
      ...rows, { ...first, field_id: 'field-3', document_id: 'office' }, { ...first, agent_id: 'agent-3', client_id: 'another-app' },
      { ...first, field_id: 'field-4', key: 'unapproved', decision: 'pending', expires_at: '2030-01-01T00:00:00Z' },
    ], 'fields');
    assert.equal(groups.length, 3);
    assert.equal(groups[0]!.related.length, 2);
    assert.equal(groups[0]!.granted, 3);
    assert.deepEqual(searchGroups(groups, 'another-app'), [groups[0]]);
    assert.deepEqual(searchGroups(groups, 'unapproved'), []);
    assert.equal(accessGroups([rows[3]!], 'fields').length, 0);
  });

  it('keeps separate sign-ins for the same app and excludes pending requests', () => {
    const view = grantView(rows, '', '');
    assert.equal(view.selected.length, 3);
    assert.deepEqual(view.visible.map((r) => r.id), ['1', '2', '3']);
    assert.equal(agentLabel(first), agentLabel(rows[2]!));
    assert.equal(agentLabel({ ...first, client_id: 'external-as', reported_name: undefined }), 'Unknown app');
    assert.equal(fieldLabel('wifi_password'), 'wifi_password');
    assert.equal(fieldLabel(' pin '), '" pin "');
  });

  it('never attributes one connection name to a different connection', () => {
    assert.equal(accessGroups(rows, 'agents')[0]!.reportedName, 'Pi');
    const other = { ...rows[2]!, reported_name: 'Other' };
    assert.equal(accessGroups([first, other], 'agents')[0]!.reportedName, undefined);
    assert.equal(accessGroups([other, first], 'agents')[0]!.reportedName, undefined);
    assert.equal(accessGroups([first, { ...other, reported_name: undefined }], 'agents')[0]!.reportedName, undefined);
  });

  it('counts the full connection when search hides a grant', () => {
    const view = grantView(rows, first.connection_id, ' WiFi_PASS ');
    assert.deepEqual(view.visible.map((r) => r.id), ['1']);
    assert.deepEqual(view.selected.map((r) => r.id), ['1', '2']);
  });

  it('finds records, fields, apps, issuers and spaces', () => {
    for (const query of ['home wi-fi', 'HouseHold', 'demo-app', 'login.example', 'router', 'Pi']) {
      assert.ok(grantView(rows, '', query).visible.length);
    }
    assert.equal(grantView(rows, '', 'unrelated').visible.length, 0);
    assert.equal(grantView(rows, 'gone', '').selected.length, 0);
  });
});

describe('secret access duration', () => {
  const end = '2030-01-01T00:00:00Z';
  const remaining = (ms: number) => timeLeft(end, Date.parse(end) - ms);
  const minute = 60000;
  const hour = 60 * minute;

  it('keeps permanent grants when a one-time grant expires', async () => {
    assert.equal(expireApprovals([first], () => assert.fail('unexpected timer')), undefined);
    const live = await new Promise<Approval[]>((resolve) => {
      expireApprovals([first, { ...rows[1]!, expires_at: '2000-01-01T00:00:00Z' }], resolve);
    });
    assert.deepEqual(live, [first]);
  });

  it('counts down to the existing expiry and hides expired choices', () => {
    assert.equal(remaining(29 * minute + 1), '30 minutes');
    assert.equal(remaining(minute), '1 minute');
    assert.equal(remaining(minute - 1), 'less than a minute');
    assert.equal(remaining(0), null);
    assert.equal(remaining(-1), null);
    assert.equal(timeLeft('invalid', 0), null);
  });

  it('keeps partial hours and days visible without understating access', () => {
    assert.equal(remaining(hour), '1 hour');
    assert.equal(remaining(hour + 30 * minute), '1 hour 30 min');
    assert.equal(remaining(24 * hour), '1 day');
    assert.equal(remaining(24 * hour + minute), '1 day 1 hr');
    assert.equal(remaining(72 * hour), '3 days');
  });
});
