import { rmSync } from 'node:fs';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { describe, expect, it } from 'vitest';
import { fakeTailscale, serveConfig, tailscaleStatus } from './fake.ts';

interface ReadResult {
  reads: number;
  updates: number;
  bad: number;
  firstBad: string | null;
}

function readConcurrently(file: string, update: () => void, minReads: number): Promise<ReadResult> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(
      `
        const { readFileSync } = require('node:fs');
        const { parentPort, workerData } = require('node:worker_threads');
        const { file, minReads } = workerData;
        let reads = 0;
        let bad = 0;
        let firstBad = null;
        parentPort.postMessage({ ready: true });
        while (reads < minReads) {
          reads++;
          const text = readFileSync(file, 'utf8');
          try {
            JSON.parse(text);
          } catch {
            bad++;
            if (firstBad === null) firstBad = text;
          }
        }
        parentPort.postMessage({ done: true, reads, bad, firstBad });
      `,
      { eval: true, workerData: { file, minReads } },
    );

    let stopped = false;
    let updates = 0;
    let pending: ReturnType<typeof setImmediate> | undefined;
    let settled: ReadResult | undefined;
    const stop = () => {
      stopped = true;
      if (pending !== undefined) clearImmediate(pending);
      pending = undefined;
    };
    const pump = () => {
      pending = undefined;
      if (stopped) return;
      for (let i = 0; i < 20; i++) {
        update();
        updates++;
      }
      if (!stopped) pending = setImmediate(pump);
    };

    worker.on('message', (msg: { ready?: boolean; done?: boolean } & Partial<ReadResult>) => {
      if (msg.ready) {
        pump();
        return;
      }
      if (msg.done) {
        stop();
        settled = {
          reads: msg.reads ?? 0,
          updates,
          bad: msg.bad ?? 0,
          firstBad: msg.firstBad ?? null,
        };
      }
    });
    worker.on('error', (err) => {
      stop();
      reject(err);
    });
    worker.on('exit', (code) => {
      stop();
      if (code !== 0) reject(new Error(`reader worker exited ${code}`));
      else if (settled) resolve(settled);
      else reject(new Error('reader worker exited without result'));
    });
  });
}

describe('fakeTailscale atomic state updates', () => {
  it('never exposes truncated serve.json while updating', async () => {
    const correct = serveConfig({
      host: 'box.tail1.ts.net',
      port: 8443,
      target: 'http://127.0.0.1:8443',
    });
    const fake = fakeTailscale(correct);
    try {
      let toggle = false;
      const result = await readConcurrently(
        join(fake.dir, 'serve.json'),
        () => {
          toggle = !toggle;
          if (toggle) fake.serveRaw('null');
          else fake.serve(correct);
        },
        2_000,
      );
      expect(result.updates).toBeGreaterThan(0);
      expect({ reads: result.reads, bad: result.bad, firstBad: result.firstBad }).toEqual({
        reads: 2_000,
        bad: 0,
        firstBad: null,
      });
    } finally {
      rmSync(fake.dir, { recursive: true, force: true });
    }
  });

  it('never exposes truncated status.json while updating', async () => {
    const online = tailscaleStatus({ onTailnet: true });
    const offline = tailscaleStatus({ onTailnet: false });
    const fake = fakeTailscale(
      serveConfig({ host: 'box.tail1.ts.net', port: 8443, target: 'http://127.0.0.1:8443' }),
      online,
    );
    try {
      let toggle = false;
      const result = await readConcurrently(
        join(fake.dir, 'status.json'),
        () => {
          toggle = !toggle;
          fake.status(toggle ? offline : online);
        },
        2_000,
      );
      expect(result.updates).toBeGreaterThan(0);
      expect({ reads: result.reads, bad: result.bad, firstBad: result.firstBad }).toEqual({
        reads: 2_000,
        bad: 0,
        firstBad: null,
      });
    } finally {
      rmSync(fake.dir, { recursive: true, force: true });
    }
  });
});
