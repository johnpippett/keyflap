import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';

export interface BoundaryCheckResult {
  ok: boolean;
  errors: string[];
}

interface JsToken {
  kind: 'word' | 'literal' | 'punct';
  value: string;
  line: number;
}

const DEPENDENCY_SECTIONS = [
  'dependencies',
  'devDependencies',
  'peerDependencies',
  'optionalDependencies',
] as const;

const REGEX_AFTER_WORD = new Set([
  'return',
  'typeof',
  'instanceof',
  'in',
  'of',
  'new',
  'delete',
  'void',
  'throw',
  'case',
  'do',
  'else',
  'yield',
  'await',
]);

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isWordStart(ch: string): boolean {
  return /[A-Za-z_$]/.test(ch);
}

function isWordChar(ch: string): boolean {
  return /[A-Za-z0-9_$]/.test(ch);
}

function isDigit(ch: string): boolean {
  return /[0-9]/.test(ch);
}

function isSpace(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r';
}

function readOptionalFile(filePath: string, label: string, errors: string[]): string | undefined {
  if (!existsSync(filePath) || !statSync(filePath).isFile()) {
    errors.push(`missing ${label}`);
    return undefined;
  }
  return readFileSync(filePath, 'utf8');
}

function readJsonRecord(
  filePath: string,
  label: string,
  errors: string[],
): Record<string, unknown> | undefined {
  const raw = readOptionalFile(filePath, label, errors);
  if (raw === undefined) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) {
      errors.push(`${label}: expected JSON object`);
      return undefined;
    }
    return parsed;
  } catch (error) {
    errors.push(
      `${label}: invalid JSON (${error instanceof Error ? error.message : String(error)})`,
    );
    return undefined;
  }
}

function checkSignerDependencies(resolvedRoot: string, errors: string[]): void {
  const label = 'packages/signer/package.json';
  const manifest = readJsonRecord(join(resolvedRoot, label), label, errors);
  if (manifest === undefined) {
    return;
  }

  for (const section of DEPENDENCY_SECTIONS) {
    const rawSection = manifest[section];
    if (rawSection === undefined) {
      continue;
    }
    if (!isRecord(rawSection)) {
      errors.push(`${label}: ${section} must be a JSON object`);
      continue;
    }

    const packageNames = Object.keys(rawSection).sort(compareAscii);
    for (const pkg of packageNames) {
      const version = rawSection[pkg];
      if (pkg !== '@aab/sources') {
        errors.push(`${label}: ${section}.${pkg} is not allowed (only @aab/sources is permitted)`);
        continue;
      }
      if (typeof version !== 'string' || !version.startsWith('workspace:')) {
        errors.push(
          `${label}: ${section}.${pkg} must use a workspace: specifier, got ${JSON.stringify(version)}`,
        );
      }
    }
  }
}

function checkSourcesDependencies(resolvedRoot: string, errors: string[]): void {
  const label = 'packages/sources/package.json';
  const manifest = readJsonRecord(join(resolvedRoot, label), label, errors);
  if (manifest === undefined) {
    return;
  }

  for (const section of DEPENDENCY_SECTIONS) {
    const rawSection = manifest[section];
    if (rawSection === undefined) {
      continue;
    }
    if (!isRecord(rawSection)) {
      errors.push(`${label}: ${section} must be a JSON object`);
      continue;
    }

    const packageNames = Object.keys(rawSection).sort(compareAscii);
    for (const pkg of packageNames) {
      errors.push(
        `${label}: ${section}.${pkg} is not allowed (@aab/sources must have zero dependencies)`,
      );
    }
  }
}

function tokenizeJs(src: string): JsToken[] {
  const tokens: JsToken[] = [];
  const stack: ('brace' | 'template')[] = [];
  const n = src.length;
  let i = 0;
  let line = 1;
  let regexOk = true;

  const advance = (count = 1) => {
    for (let k = 0; k < count && i < n; k++) {
      if (src[i] === '\n') {
        line++;
      }
      i++;
    }
  };

  const scanTemplate = () => {
    const startLine = line;
    while (i < n) {
      const c = src[i];
      if (c === '\\') {
        advance(2);
      } else if (c === '`') {
        advance();
        tokens.push({ kind: 'literal', value: '``', line: startLine });
        regexOk = false;
        return;
      } else if (c === '$' && src[i + 1] === '{') {
        advance(2);
        stack.push('template');
        regexOk = true;
        return;
      } else {
        advance();
      }
    }
    regexOk = false;
  };

  const scanQuoted = (quote: string) => {
    const startLine = line;
    advance();
    while (i < n && src[i] !== quote) {
      advance(src[i] === '\\' ? 2 : 1);
    }
    if (i < n) {
      advance();
    }
    tokens.push({ kind: 'literal', value: quote + quote, line: startLine });
  };

  const tryScanRegex = (): boolean => {
    let j = i + 1;
    let inClass = false;
    while (j < n) {
      const c = src[j];
      if (c === '\n') {
        return false;
      }
      if (c === '\\') {
        j += 2;
      } else if (c === '[') {
        inClass = true;
        j++;
      } else if (c === ']') {
        inClass = false;
        j++;
      } else if (c === '/' && !inClass) {
        j++;
        while (j < n && isWordChar(src[j] ?? '')) {
          j++;
        }
        const startLine = line;
        advance(j - i);
        tokens.push({ kind: 'literal', value: '//', line: startLine });
        return true;
      } else {
        j++;
      }
    }
    return false;
  };

  if (src.startsWith('#!')) {
    while (i < n && src[i] !== '\n') {
      advance();
    }
  }

  while (i < n) {
    const c = src[i] ?? '';
    const d = src[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && src[i] !== '\n') {
        advance();
      }
    } else if (c === '/' && d === '*') {
      advance(2);
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        advance();
      }
      if (i < n) {
        advance(2);
      }
    } else if (c === '"' || c === "'") {
      scanQuoted(c);
      regexOk = false;
    } else if (c === '`') {
      advance();
      scanTemplate();
    } else if (c === '/') {
      if (regexOk && tryScanRegex()) {
        regexOk = false;
      } else {
        tokens.push({ kind: 'punct', value: '/', line });
        advance();
        regexOk = true;
      }
    } else if (c === '{') {
      stack.push('brace');
      tokens.push({ kind: 'punct', value: '{', line });
      advance();
      regexOk = true;
    } else if (c === '}') {
      const frame = stack.pop();
      tokens.push({ kind: 'punct', value: '}', line });
      advance();
      if (frame === 'template') {
        scanTemplate();
      } else {
        regexOk = true;
      }
    } else if (c === ')' || c === ']') {
      tokens.push({ kind: 'punct', value: c, line });
      advance();
      regexOk = false;
    } else if (isWordStart(c)) {
      const start = i;
      const startLine = line;
      while (i < n && isWordChar(src[i] ?? '')) {
        advance();
      }
      const word = src.slice(start, i);
      const prev = tokens[tokens.length - 1];
      const isMember = prev?.kind === 'punct' && prev.value === '.';
      tokens.push({ kind: 'word', value: word, line: startLine });
      regexOk = !isMember && REGEX_AFTER_WORD.has(word);
    } else if (isDigit(c)) {
      const startLine = line;
      while (i < n && (isWordChar(src[i] ?? '') || src[i] === '.')) {
        advance();
      }
      tokens.push({ kind: 'literal', value: '0', line: startLine });
      regexOk = false;
    } else if (isSpace(c)) {
      advance();
    } else {
      tokens.push({ kind: 'punct', value: c, line });
      advance();
      regexOk = true;
    }
  }

  return tokens;
}

function isObjectPropertyKey(prev: JsToken | undefined, next: JsToken | undefined): boolean {
  return (
    next?.kind === 'punct' &&
    next.value === ':' &&
    prev?.kind === 'punct' &&
    (prev.value === '{' || prev.value === ',')
  );
}

function checkWebAuthnOverridePlainJs(resolvedRoot: string, errors: string[]): void {
  const label = 'packages/shim/src/page/webauthn-override.js';
  const source = readOptionalFile(join(resolvedRoot, label), label, errors);
  if (source === undefined) {
    return;
  }

  const tokens = tokenizeJs(source);
  let foundModuleOrRequire = false;

  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token === undefined || token.kind !== 'word') {
      continue;
    }
    const prev = i > 0 ? tokens[i - 1] : undefined;
    const next = i + 1 < tokens.length ? tokens[i + 1] : undefined;
    const isMember = prev?.kind === 'punct' && prev.value === '.';

    if (token.value === 'import' && !isMember && !isObjectPropertyKey(prev, next)) {
      errors.push(`${label}:${token.line}: contains ES module import`);
      foundModuleOrRequire = true;
    } else if (token.value === 'export' && !isMember && !isObjectPropertyKey(prev, next)) {
      errors.push(`${label}:${token.line}: contains ES module export`);
      foundModuleOrRequire = true;
    } else if (
      token.value === 'require' &&
      !isMember &&
      !(prev?.kind === 'word' && prev.value === 'function') &&
      next?.kind === 'punct' &&
      next.value === '('
    ) {
      errors.push(`${label}:${token.line}: contains require() call`);
      foundModuleOrRequire = true;
    }
  }

  if (!foundModuleOrRequire) {
    try {
      new Script(source, { filename: label });
    } catch (error) {
      errors.push(
        `${label}: invalid classic script (${error instanceof Error ? error.message : String(error)})`,
      );
    }
  }
}

export function checkBoundaries(rootDir: string): BoundaryCheckResult {
  const resolvedRoot = resolve(rootDir);
  const errors: string[] = [];

  checkSignerDependencies(resolvedRoot, errors);
  checkSourcesDependencies(resolvedRoot, errors);
  checkWebAuthnOverridePlainJs(resolvedRoot, errors);

  return {
    ok: errors.length === 0,
    errors,
  };
}

function parseCliArgs(argv: string[]): string {
  let positional: string | undefined;
  for (const arg of argv) {
    if (arg.startsWith('-')) {
      throw new Error(`unknown option: ${arg}`);
    }
    if (positional === undefined) {
      positional = arg;
    } else {
      throw new Error(`unexpected argument: ${arg}`);
    }
  }
  const defaultRoot = fileURLToPath(new URL('..', import.meta.url));
  return resolve(positional ?? defaultRoot);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const rootDir = parseCliArgs(process.argv.slice(2));
    const result = checkBoundaries(rootDir);
    if (!result.ok) {
      process.stderr.write(
        `boundary violation:\n${result.errors.map((error) => `  - ${error}`).join('\n')}\n`,
      );
      process.exit(1);
    }
    process.stdout.write('boundaries ok\n');
  } catch (error) {
    process.stderr.write(
      `check-boundaries: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    process.exit(1);
  }
}
