import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  openSync,
  readSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';

const READ_FLAGS =
  constants.O_RDONLY |
  constants.O_NOFOLLOW |
  (constants.O_NONBLOCK ?? 0) |
  (constants.O_NOCTTY ?? 0);

export function readPrivateFile(
  path: string,
  label: string,
  maxBytes = 1024 * 1024,
): string | null {
  let fd = -1;
  try {
    try {
      fd = openSync(path, READ_FLAGS);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') return null;
      if (code === 'ELOOP') throw new Error(`${label} is not a regular file`);
      throw err;
    }
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error(`${label} is not a regular file`);
    const uid = typeof process.getuid === 'function' ? process.getuid() : null;
    if (uid !== null && st.uid !== uid) throw new Error(`${label} is owned by another user`);
    if ((st.mode & 0o077) !== 0) throw new Error(`${label} is accessible to other users`);
    if (st.size > maxBytes) throw new Error(`${label} is too large`);
    const chunks: Buffer[] = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(Math.min(Math.max(maxBytes + 1, 1), 64 * 1024));
    for (;;) {
      let n = 0;
      try {
        n = readSync(fd, buf, 0, Math.min(buf.length, maxBytes + 1 - total), null);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === 'EINTR') continue;
        throw err;
      }
      if (n === 0) break;
      total += n;
      if (total > maxBytes) throw new Error(`${label} is too large`);
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}

export function writePrivateFileAtomic(path: string, data: string): void {
  const dir = dirname(path);
  const tmp = join(dir, `.keyflap-${process.pid}-${randomBytes(6).toString('hex')}.tmp`);
  let fd = -1;
  try {
    fd = openSync(
      tmp,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    );
    writeFileSync(fd, data, 'utf8');
    fsyncSync(fd);
    closeSync(fd);
    fd = -1;
    renameSync(tmp, path);
    let dirFd = -1;
    try {
      dirFd = openSync(dir, constants.O_RDONLY);
      fsyncSync(dirFd);
    } catch {
      void 0;
    } finally {
      if (dirFd >= 0) closeSync(dirFd);
    }
  } catch (err) {
    if (fd >= 0) closeSync(fd);
    try {
      unlinkSync(tmp);
    } catch {}
    throw err;
  }
}
