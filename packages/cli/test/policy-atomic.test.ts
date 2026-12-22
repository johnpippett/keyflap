import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, PolicyStore } from '@aab/core';
import { describe, expect, it } from 'vitest';
import { policyRemove, policySet } from '../src/policy.ts';

describe('policy mutations and audit entries are atomic', () => {
  it('rolls back policySet and policyRemove when audit append fails', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kf-pol-tx-'));
    try {
      const db = openDb(join(dir, 'broker.sqlite'));
      db.exec(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'audit_full'); END;",
      );
      expect(() =>
        policySet(
          {
            dataDir: dir,
            db,
            site: 'example.com',
            agent: null,
            mode: 'deny',
            allowForMs: null,
            sessionTtlMs: undefined,
          },
          () => {},
        ),
      ).toThrow(/audit_full/);
      expect(new PolicyStore(db).list()).toEqual([]);

      db.exec('DROP TRIGGER fail_audit;');
      policySet(
        {
          dataDir: dir,
          db,
          site: 'example.com',
          agent: null,
          mode: 'deny',
          allowForMs: null,
          sessionTtlMs: undefined,
        },
        () => {},
      );
      expect(new PolicyStore(db).list()).toHaveLength(1);

      db.exec(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'audit_full'); END;",
      );
      expect(() =>
        policyRemove({ dataDir: dir, db, site: 'example.com', agent: null }, () => {}),
      ).toThrow(/audit_full/);
      expect(new PolicyStore(db).list()).toHaveLength(1);
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
