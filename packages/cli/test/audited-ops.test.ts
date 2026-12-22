import { describe, expect, it } from 'vitest';
import { AuditedAdminOps } from '../src/service/audited-ops.ts';

describe('AuditedAdminOps isolates recordResult failures', () => {
  it('returns the handler result and does not record failure when recordResult(op, true) throws', async () => {
    const calls: [string, boolean][] = [];
    const ops = new AuditedAdminOps(
      () => {},
      (op, ok) => {
        calls.push([op, ok]);
        if (ok) throw new Error('disk full');
      },
    );
    ops.register('test.ok', () => ({ done: true }));
    await expect(ops.dispatch('test.ok', {})).resolves.toEqual({ done: true });
    expect(calls).toEqual([['test.ok', true]]);
  });

  it('preserves the original handler error when recordResult(op, false) throws', async () => {
    const ops = new AuditedAdminOps(
      () => {},
      () => {
        throw new Error('audit write failed');
      },
    );
    ops.register('test.fail', () => {
      throw new Error('original failure');
    });
    await expect(ops.dispatch('test.fail', {})).rejects.toThrow('original failure');
  });
});
