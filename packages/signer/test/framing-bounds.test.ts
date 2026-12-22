import { EventEmitter } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { connect, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AdminOps, MAX_ADMIN_LINE, startAdminServer } from '../src/admin-wire.ts';
import { type Frame, readFrames } from '../src/protocol.ts';

describe('signer and admin wire framing', () => {
  it('reassembles a frame delivered one byte at a time', () => {
    const sock = new EventEmitter() as unknown as Socket;
    const frames: Frame[] = [];
    const errors: Error[] = [];
    readFrames(
      sock,
      (f) => frames.push(f),
      (e) => errors.push(e),
    );
    const body = Buffer.from(JSON.stringify({ t: 'hello', nonce: 'abc123' }), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32BE(body.length, 0);
    const full = Buffer.concat([header, body]);
    for (let i = 0; i < full.length; i++) sock.emit('data', full.subarray(i, i + 1));
    expect(errors).toEqual([]);
    expect(frames).toEqual([{ t: 'hello', nonce: 'abc123' }]);
  });

  it('rejects an oversized single-chunk admin line even when it includes a newline', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kf-admin-line-'));
    const sockPath = join(dir, 'admin.sock');
    const ops = new AdminOps();
    ops.register('status', () => ({ ok: true }));
    const server = await startAdminServer({ listen: { path: sockPath }, ops });
    try {
      const payload = `${JSON.stringify({ op: 'status', params: { pad: 'x'.repeat(MAX_ADMIN_LINE + 100) } })}\n`;
      const response = await new Promise<string>((resolve, reject) => {
        const s = connect(sockPath);
        let data = '';
        s.on('error', reject);
        s.on('data', (c) => {
          data += c.toString('utf8');
        });
        s.on('end', () => resolve(data));
        s.once('connect', () => s.write(payload));
      });
      expect(JSON.parse(response)).toEqual({ ok: false, error: 'request too large' });
    } finally {
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
