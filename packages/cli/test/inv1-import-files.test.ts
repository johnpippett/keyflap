import { mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ImportError, readExport } from '../src/password-import.ts';
import { runServiceCommand } from '../src/service/cli.ts';
import { SERVICE_PATHS } from '../src/service/paths.ts';
import { tmpDir } from './helpers.ts';

let dir: string;
let file: string;
let link: string;

beforeEach(() => {
  dir = tmpDir();
  file = join(dir, 'Passwords.csv');
  link = join(dir, 'LinkedPasswords.csv');
  writeFileSync(
    file,
    'name,url,username,password,note\nLocal RP,https://rp.localhost/,alice,fixture-password,\n',
    { mode: 0o600 },
  );
  symlinkSync(file, link);
});

afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('invariant 1: password export file reads (SCR-311 #8)', () => {
  it('parses a regular export and refuses a link or directory', () => {
    const directory = join(dir, 'NotAFile.csv');
    mkdirSync(directory);
    expect(readExport(file).logins).toHaveLength(1);
    expect(() => readExport(link)).toThrow(ImportError);
    expect(() => readExport(directory)).toThrow(ImportError);
  });

  it('rejects a linked service import before asking the service for passwords', async () => {
    await expect(
      runServiceCommand(
        { kind: 'password-import', dataDir: dir, file: link, sites: [], expect: null, all: false },
        () => {},
        { ...SERVICE_PATHS, adminSocket: join(dir, 'not-running.sock') },
      ),
    ).rejects.toThrow(/is a symbolic link/);
  });
});
