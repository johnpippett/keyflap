import { join } from 'node:path';
import type { Check } from './doctor.ts';
import { HERMES_PLUGIN_NAME } from './host-config.ts';
import type { AgentInfo } from './setup/backend.ts';
import { parseJsonFile } from './setup/claude-config.ts';
import type { System } from './setup/system.ts';

const CONTAINER_BACKENDS = ['docker', 'singularity', 'modal', 'daytona', 'vercel_sandbox'];

export function hermesTerminalBackend(yaml: string): string | null {
  const lines = yaml.split(/\r?\n/);
  let terminalBlock: string[] | null = null;
  let terminalCount = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (/^\s*$/.test(line) || /^\s*#/.test(line)) continue;
    if (/^\S/.test(line)) {
      const m = /^terminal\s*:(.*)$/.exec(line);
      if (m) {
        terminalCount++;
        if (terminalCount > 1) return null;
        const rest = (m[1] ?? '').trim();
        if (rest !== '' && !rest.startsWith('#')) return null;
        const body: string[] = [];
        for (let j = i + 1; j < lines.length; j++) {
          const next = lines[j] as string;
          if (/^\s*$/.test(next) || /^\s*#/.test(next)) continue;
          if (/^\S/.test(next)) break;
          body.push(next);
        }
        terminalBlock = body;
      }
    }
  }
  if (terminalCount !== 1 || !terminalBlock || terminalBlock.length === 0) return null;
  const firstIndent = (terminalBlock[0] as string).match(/^\s*/)?.[0].length ?? 0;
  if (firstIndent === 0) return null;
  let backend: string | null = null;
  let backendCount = 0;
  for (const line of terminalBlock) {
    const trimmed = line.trim();
    if (trimmed.startsWith('<<:') || /(?:^|\s)[&*][A-Za-z0-9_-]+/.test(trimmed)) return null;
    const indent = line.match(/^\s*/)?.[0].length ?? 0;
    if (indent !== firstIndent) continue;
    const m = /^backend\s*:\s*["']?([A-Za-z0-9_-]+)["']?\s*(#.*)?$/.exec(trimmed);
    if (/^backend\s*:/.test(trimmed)) {
      if (!m) return null;
      backendCount++;
      if (backendCount > 1) return null;
      backend = m[1] as string;
    }
  }
  return backend;
}

function stripTomlComment(line: string): string | null {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i] as string;
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  if (inSingle || inDouble) return null;
  return line;
}

function parseTomlString(raw: string): string | null {
  const s = raw.trim();
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try {
      const v = JSON.parse(s) as unknown;
      return typeof v === 'string' ? v : null;
    } catch {
      return null;
    }
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    const inner = s.slice(1, -1);
    return inner.includes("'") ? null : inner;
  }
  return null;
}

function splitTomlPath(raw: string): string[] | null {
  const parts: string[] = [];
  let i = 0;
  const s = raw.trim();
  while (i < s.length) {
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++;
    if (i >= s.length) break;
    if (s[i] === '"' || s[i] === "'") {
      const q = s[i] as string;
      let j = i + 1;
      let esc = false;
      while (j < s.length) {
        const ch = s[j] as string;
        if (q === '"' && esc) {
          esc = false;
        } else if (q === '"' && ch === '\\') {
          esc = true;
        } else if (ch === q) {
          break;
        }
        j++;
      }
      if (j >= s.length) return null;
      const val = parseTomlString(s.slice(i, j + 1));
      if (val === null) return null;
      parts.push(val);
      i = j + 1;
    } else {
      let j = i;
      while (j < s.length && /[A-Za-z0-9_-]/.test(s[j] as string)) j++;
      if (j === i) return null;
      parts.push(s.slice(i, j));
      i = j;
    }
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++;
    if (i < s.length) {
      if (s[i] !== '.') return null;
      i++;
    }
  }
  return parts.length > 0 ? parts : null;
}

function splitTomlAssignment(line: string): [string, string] | null {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i] as string;
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '=') {
      return [line.slice(0, i).trim(), line.slice(i + 1).trim()];
    }
  }
  return null;
}

export function codexDenyActive(toml: string, paths: string[]): boolean {
  const lines = toml.split(/\r?\n/);
  let inMulti: '"""' | "'''" | null = null;
  let section: string[] = [];
  let defaultProfile: string | null = null;
  let defaultProfileCount = 0;
  const tables = new Map<string, Map<string, string>>();
  for (const rawLine of lines) {
    if (inMulti !== null) {
      if (rawLine.includes(inMulti)) inMulti = null;
      continue;
    }
    if (/=\s*"""/.test(rawLine) && !/=\s*""".*"""/.test(rawLine)) {
      inMulti = '"""';
      continue;
    }
    if (/=\s*'''/.test(rawLine) && !/=\s*'''.*'''/.test(rawLine)) {
      inMulti = "'''";
      continue;
    }
    const stripped = stripTomlComment(rawLine);
    if (stripped === null) return false;
    const line = stripped.trim();
    if (!line) continue;
    if (line.startsWith('[') && !line.startsWith('[[')) {
      if (!line.endsWith(']')) return false;
      const header = splitTomlPath(line.slice(1, -1));
      if (!header) return false;
      section = header;
      continue;
    }
    if (line.startsWith('[[')) {
      section = ['__array__'];
      continue;
    }
    const kv = splitTomlAssignment(line);
    if (!kv) continue;
    const keyParts = splitTomlPath(kv[0]);
    if (!keyParts) return false;
    const fullPath = [...section, ...keyParts];
    if (fullPath.length === 1 && fullPath[0] === 'default_permissions') {
      const val = parseTomlString(kv[1]);
      if (val === null) return false;
      defaultProfileCount++;
      if (defaultProfileCount > 1) return false;
      defaultProfile = val;
      continue;
    }
    if (fullPath.length === 4 && fullPath[0] === 'permissions' && fullPath[2] === 'filesystem') {
      const profile = fullPath[1] as string;
      const target = fullPath[3] as string;
      const val = parseTomlString(kv[1]);
      let tbl = tables.get(profile);
      if (!tbl) {
        tbl = new Map<string, string>();
        tables.set(profile, tbl);
      }
      tbl.set(target, val ?? '');
    }
  }
  if (inMulti !== null || defaultProfileCount !== 1 || !defaultProfile) return false;
  const active = tables.get(defaultProfile);
  if (!active) return false;
  return paths.some((p) => active.get(p) === 'deny');
}

function activeAgent(agents: AgentInfo[] | null, id: unknown): Check['status'] | 'unknown' {
  if (agents === null) return 'unknown';
  return agents.some((a) => a.id === id && !a.revoked) ? 'ok' : 'fail';
}

function isDirectAgent(agents: AgentInfo[] | null, id: unknown): boolean {
  return Boolean(agents?.some((a) => a.id === id && !a.revoked && a.intentMode === 'direct'));
}

export function hostChecks(o: {
  sys: System;
  read: (path: string) => string | null;
  home: string;
  denyDir: string;
  agents: AgentInfo[] | null;
}): Check[] {
  const { sys } = o;
  const checks: Check[] = [];
  const hermes = sys.env.HERMES_HOME || join(o.home, '.hermes');
  const pluginCfg = join(hermes, 'plugins', HERMES_PLUGIN_NAME, 'config.json');
  const cfgText = o.read(pluginCfg);
  if (cfgText !== null) {
    const cfg = parseJsonFile(cfgText) as { agent?: unknown; owners?: unknown } | null | undefined;
    if (!isDirectAgent(o.agents, cfg?.agent)) {
      const ownersOk = Array.isArray(cfg?.owners) && cfg.owners.length > 0;
      const agent = activeAgent(o.agents, cfg?.agent);
      const pluginOk =
        sys.exists(join(hermes, 'plugins', HERMES_PLUGIN_NAME, '__init__.py')) && ownersOk;
      checks.push(
        !pluginOk || agent === 'fail'
          ? {
              id: 'hermes-plugin',
              status: 'fail',
              detail: !pluginOk
                ? `${pluginCfg}: plugin files or owners missing`
                : 'the keyflap-intent plugin points at an unknown or revoked agent',
              fix: 'keyflap setup --host hermes (or keyflap agent add <name> --host hermes)',
            }
          : {
              id: 'hermes-plugin',
              status: 'ok',
              detail: `keyflap-intent plugin in ${hermes}/plugins`,
            },
      );
      const yaml = o.read(join(hermes, 'config.yaml')) ?? '';
      const enabled = new RegExp(`^\\s*-\\s*["']?${HERMES_PLUGIN_NAME}["']?\\s*(#.*)?$`, 'm').test(
        yaml,
      );
      const backend = hermesTerminalBackend(yaml) ?? 'local';
      checks.push(
        CONTAINER_BACKENDS.includes(backend)
          ? { id: 'hermes-backend', status: 'ok', detail: `terminal.backend: ${backend}` }
          : {
              id: 'hermes-backend',
              status: 'fail',
              detail: `terminal.backend is ${backend}: the model's tools can read the host token`,
              fix: `set terminal.backend: docker in ${hermes}/config.yaml (docs/integrations/hermes.md)`,
            },
      );
      checks.push(
        enabled
          ? { id: 'hermes-enabled', status: 'ok', detail: 'plugins.enabled lists keyflap-intent' }
          : {
              id: 'hermes-enabled',
              status: 'warn',
              detail: 'keyflap-intent is not in plugins.enabled: no intents are recorded',
              fix: `add "- ${HERMES_PLUGIN_NAME}" under plugins.enabled in ${hermes}/config.yaml`,
            },
      );
    }
  }
  const codex = sys.env.CODEX_HOME || join(o.home, '.codex');
  const hooks = o.read(join(codex, 'hooks.json'));
  if (hooks !== null && / hook codex --agent /.test(hooks)) {
    const id = / hook codex --agent '?([0-9a-f-]{36})/.exec(hooks)?.[1];
    if (!isDirectAgent(o.agents, id)) {
      const agent = activeAgent(o.agents, id);
      checks.push(
        agent === 'fail'
          ? {
              id: 'codex-hook',
              status: 'fail',
              detail: 'the Codex hook points at an unknown or revoked agent',
              fix: 'keyflap setup --host codex',
            }
          : {
              id: 'codex-hook',
              status: 'ok',
              detail: `UserPromptSubmit hook in ${codex}/hooks.json`,
            },
      );
      const toml = o.read(join(codex, 'config.toml')) ?? '';
      const rel = o.denyDir.startsWith(`${o.home}/`) ? `~${o.denyDir.slice(o.home.length)}` : null;
      const denied = codexDenyActive(
        toml,
        [o.denyDir, rel].filter((p): p is string => p !== null),
      );
      checks.push(
        denied
          ? { id: 'codex-deny', status: 'ok', detail: 'a permission profile denies the data dir' }
          : {
              id: 'codex-deny',
              status: 'fail',
              detail: `${codex}/config.toml does not deny ${o.denyDir} to the model's commands`,
              fix: 'merge the config.toml lines keyflap agent add --host codex prints (docs/integrations/codex.md)',
            },
      );
    }
  }
  return checks;
}
