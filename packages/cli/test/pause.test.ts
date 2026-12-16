import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AgentRegistry, AuditLog, openDb, SessionStateRepo, withItemSigner } from '@aab/core';
import { afterEach, describe, expect, it } from 'vitest';
import { parseCli } from '../src/args.ts';
import { brokerPause, brokerResume, formatPauseOutcome } from '../src/pause.ts';
import { status } from '../src/status.ts';

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop() as string, { recursive: true, force: true });
  }
});

describe('keyflap pause and resume CLI (KEYF-126)', () => {
  it('parses pause and resume commands with --json and --data-dir', () => {
    expect(parseCli(['pause', '--data-dir', '/tmp/kf', '--json'])).toEqual({
      kind: 'pause',
      dataDir: '/tmp/kf',
      json: true,
    });
    expect(parseCli(['resume', '--data-dir', '/tmp/kf'])).toEqual({
      kind: 'resume',
      dataDir: '/tmp/kf',
      json: false,
    });
  });

  it('pauses and resumes offline in dev mode, queuing session clears and updating status and audit', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kf-pause-'));
    tempDirs.push(dataDir);
    const db = openDb(join(dataDir, 'broker.sqlite'));
    const agent = new AgentRegistry(db).add('claude');
    db.close();

    const unlock = async () => 'test-passphrase';
    let pauseOut = '';
    const paused = await brokerPause({ dataDir, json: false, unlock }, (t) => {
      pauseOut += t;
    });
    expect(paused.paused).toBe(true);
    expect(paused.offline).toBe(true);
    expect(paused.agents).toBe(1);
    expect(pauseOut).toContain('Keyflap paused');
    expect(pauseOut).toContain('keyflap resume');

    const persisted = await withItemSigner(dataDir, 'test-passphrase', (s) => s.pauseStatus());
    expect(persisted).toEqual({ paused: true, pausedAt: paused.pausedAt });

    const db2 = openDb(join(dataDir, 'broker.sqlite'));
    expect(new SessionStateRepo(db2).clearRequests()).toHaveLength(1);
    expect(new AgentRegistry(db2).byId(agent.id)).not.toBeNull();
    const audit2 = new AuditLog(db2);
    expect(audit2.verify()).toBeNull();
    expect(audit2.all().some((r) => r.event_type === 'broker.paused')).toBe(true);
    db2.close();

    let statusText = '';
    const reportPaused = status({ dataDir, json: false }, (t) => {
      statusText += t;
    });
    expect(reportPaused.paused).toBe(true);
    expect(statusText).toContain('Paused');

    let resumeOut = '';
    const resumed = await brokerResume({ dataDir, json: false, unlock }, (t) => {
      resumeOut += t;
    });
    expect(resumed).toEqual({ paused: false, wasPaused: true, offline: true });
    expect(resumeOut).toContain('Keyflap resumed');

    expect(await withItemSigner(dataDir, 'test-passphrase', (s) => s.pauseStatus())).toEqual({
      paused: false,
      pausedAt: null,
    });
    let resumedText = '';
    const reportResumed = status({ dataDir, json: false }, (t) => {
      resumedText += t;
    });
    expect(reportResumed.paused).toBe(false);
    expect(resumedText).toContain('Not paused (daemon stopped)');
    expect(resumedText).not.toContain('Running');
    expect(reportResumed.audit.intact).toBe(true);
    expect(reportResumed.audit.last.some((e) => e.event === 'broker.resumed')).toBe(true);

    const unreachableText = formatPauseOutcome(
      {
        paused: true,
        pausedAt: paused.pausedAt,
        alreadyPaused: false,
        grantsCleared: 0,
        approvalsCancelled: 0,
        handoffsEnded: 0,
        agents: 0,
        cookies: 0,
        pages: 0,
        coreUnreachable: true,
      },
      false,
      'sudo keyflap resume',
    );
    expect(unreachableText).toContain('keyflap-core is not running');
    expect(unreachableText).not.toContain('queued session clear');
  });
});
