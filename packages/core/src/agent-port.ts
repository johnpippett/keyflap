import { randomBytes } from 'node:crypto';
import type {
  AgentBrowserPort,
  AuthOutcome,
  AuthStatus,
  HandoffOutcome,
  Locator,
  PageInfo,
  SnapshotResult,
} from '@aab/mcp';
import { ToolError } from '@aab/mcp';
import { checkEgress, type EgressPolicy } from '@aab/shim';
import { errors, type Page, type Locator as PwLocator } from 'playwright';
import type { AgentIdentity, Broker, DirectBlock } from './broker.ts';
import { detectStep, FillDriver } from './fill.ts';
import type { IntentGuardEvaluator } from './guard.ts';
import { sanitizeGuardText } from './guard-contract.ts';
import { type HandoffManager, handoffWaitMs } from './handoff.ts';
import {
  type OriginCheck,
  registrableDomain,
  rpIdAllowedForHost,
  verifiedOriginOfPage,
} from './origin.ts';
import {
  MIN_SCRUBBED_LENGTH,
  REDACTED,
  scrubDeep,
  scrubString,
  secretForms,
  truncateScrubbed,
} from './scrub.ts';
import type { AgentSession, AgentSessions } from './sessions.ts';

export const DEFAULT_AUTH_TIMEOUT_MS = 30_000;
export const MAX_AUTH_TIMEOUT_MS = 120_000;
const DEFAULT_ACTION_TIMEOUT_MS = 10_000;
const DEFAULT_NAVIGATION_TIMEOUT_MS = 30_000;
const MAX_URL = 8192;
const MAX_LOCATOR_STRING = 1000;
const MAX_TYPED = 10_000;
const MAX_SNAPSHOT = 200_000;
const MAX_SENSITIVE_FIELDS = 50;
const DEFAULT_EXCLUSIVE_WAIT_MS = 20_000;

export const SENSITIVE_FIELDS_CSS = [
  'input[type="password" i]',
  '[autocomplete~="one-time-code" i]',
  '[autocomplete~="current-password" i]',
  '[autocomplete~="new-password" i]',
].join(', ');

export { REDACTED };

const TEXT_FIELDS_CSS = 'input, textarea, [contenteditable]:not([contenteditable="false" i])';

export interface AgentPortOptions {
  agent: AgentIdentity;
  sessions: AgentSessions;
  broker: Broker;
  isActive: () => boolean;
  actionTimeoutMs?: number;
  navigationTimeoutMs?: number;
  fillStepTimeoutMs?: number;
  exclusiveWaitMs?: number;
  refreshCredentials?: () => Promise<void>;
  handoffs?: HandoffManager | null;
  intentGuard?: IntentGuardEvaluator | null;
  egress?: EgressPolicy;
}

export const HANDOFF_IN_PROGRESS =
  'a human check is in progress on your page; call browser_handoff to wait for it';
export const GUARD_INJECTION_BANNER =
  '[keyflap-guard: possible prompt injection detected in page content]';
const MAX_GUARD_STEPS = 5;
const MAX_GUARD_FIELD = 160;

interface CallCtx {
  exclusive<T>(fn: () => Promise<T>): Promise<T>;
}

type Obj = Record<string, unknown>;
const isPlainObject = (v: unknown): v is Obj => {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

// biome-ignore lint/suspicious/noControlCharactersInRegex: rejecting them is the point
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

function str(v: unknown, field: string, max = MAX_LOCATOR_STRING): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > max || CONTROL.test(v)) {
    throw new ToolError(`target.${field} must be a non-empty string of at most ${max} characters`);
  }
  return v;
}

const LOCATOR_KINDS = ['role', 'text', 'label', 'placeholder', 'css', 'ref'] as const;
type LocatorKind = (typeof LOCATOR_KINDS)[number];
const LOCATOR_EXTRAS: Record<LocatorKind, readonly string[]> = {
  role: ['name', 'exact'],
  text: ['exact'],
  label: ['exact'],
  placeholder: ['exact'],
  css: [],
  ref: [],
};

const ENGINE_PREFIX = /^\s*[a-zA-Z0-9_+\-:*]+\s*=/;
const CSS_ATTR_MATCHER = /\[[^\]]*[=~|^$*]/;
const CSS_TEXT_PSEUDO = /:(?:has-text|text|text-is|text-matches|nth-match)\s*\(/i;
const CSS_ESCAPED_PSEUDO = /:[a-zA-Z_-]*\\/;
export function checkCss(css: string): string {
  if (css.includes('>>')) throw new ToolError('target.css must be plain CSS (no ">>" chains)');
  const t = css.trimStart();
  if (ENGINE_PREFIX.test(t) || t.startsWith('//') || t.startsWith('..') || /^["'`]/.test(t)) {
    throw new ToolError('target.css must be plain CSS (no selector-engine prefixes)');
  }
  if (CSS_ATTR_MATCHER.test(css)) {
    throw new ToolError('target.css may not use attribute value matchers');
  }
  if (CSS_TEXT_PSEUDO.test(css) || CSS_ESCAPED_PSEUDO.test(css)) {
    throw new ToolError('target.css must be plain CSS (no text-matching pseudo-classes)');
  }
  return css;
}

export type ParsedLocator =
  | { kind: 'role'; role: string; name?: string; exact?: boolean }
  | { kind: 'text' | 'label' | 'placeholder'; value: string; exact?: boolean }
  | { kind: 'css'; css: string }
  | { kind: 'ref'; ref: string };

export function parseLocator(target: unknown): ParsedLocator {
  if (!isPlainObject(target)) throw new ToolError('target must be an object');
  const keys = Object.keys(target);
  const kinds = LOCATOR_KINDS.filter((k) => keys.includes(k));
  if (kinds.length !== 1) {
    throw new ToolError(`target must have exactly one of: ${LOCATOR_KINDS.join(', ')}`);
  }
  const kind = kinds[0] as LocatorKind;
  for (const k of keys) {
    if (k !== kind && !LOCATOR_EXTRAS[kind].includes(k)) {
      throw new ToolError(`target.${k} is not allowed with target.${kind}`);
    }
  }
  let exact: boolean | undefined;
  if ('exact' in target) {
    if (typeof target.exact !== 'boolean') throw new ToolError('target.exact must be a boolean');
    exact = target.exact;
  }
  const withExact = <T extends object>(o: T) => (exact === undefined ? o : { ...o, exact });
  switch (kind) {
    case 'role': {
      const role = str(target.role, 'role', 64);
      if (!/^[a-z]+$/.test(role)) throw new ToolError('target.role must be an ARIA role name');
      const name = 'name' in target ? str(target.name, 'name') : undefined;
      return withExact(name === undefined ? { kind, role } : { kind, role, name });
    }
    case 'css':
      return { kind, css: checkCss(str(target.css, 'css')) };
    case 'ref': {
      const ref = str(target.ref, 'ref', 64);
      if (!/^[A-Za-z0-9_-]+$/.test(ref)) throw new ToolError('target.ref must be a snapshot ref');
      return { kind, ref };
    }
    default:
      return withExact({ kind, value: str(target[kind], kind) });
  }
}

function toPlaywright(
  page: Page,
  l: ParsedLocator,
  resolveRef: (page: Page, ref: string) => string,
): PwLocator {
  const ex = 'exact' in l && l.exact !== undefined ? { exact: l.exact } : {};
  switch (l.kind) {
    case 'role':
      return page.getByRole(l.role as Parameters<Page['getByRole']>[0], {
        ...(l.name !== undefined ? { name: l.name } : {}),
        ...ex,
      });
    case 'text':
      return page.getByText(l.value, ex);
    case 'label':
      return page.getByLabel(l.value, ex);
    case 'placeholder':
      return page.getByPlaceholder(l.value, ex);
    case 'css':
      return page.locator(`css=${l.css}`);
    case 'ref':
      return page.getByRef(resolveRef(page, l.ref));
  }
}

function directBlockMessage(agent: AgentIdentity, block: DirectBlock): string {
  switch (block.reason) {
    case 'agent_paused':
      return `agent_paused: agent "${agent.name}" (${agent.id}) is paused after repeated denied or timed-out requests; run \`keyflap agent resume ${agent.id}\` to resume`;
    case 'cooldown_active':
      return `cooldown_active: wait ${block.remainingSec}s before requesting another login or handoff`;
    case 'rate_limited':
      return `rate_limited: direct MCP request limit reached (max 3 per 10 minutes); retry in ${block.remainingSec}s`;
    case 'approval_pending':
      return 'approval_pending: an approval request is already waiting on your phone';
  }
}

function parseTimeout(opts: unknown): number {
  if (opts === undefined || opts === null) return DEFAULT_AUTH_TIMEOUT_MS;
  if (!isPlainObject(opts)) throw new ToolError('options must be an object');
  const t = opts.timeoutMs;
  if (t === undefined) return DEFAULT_AUTH_TIMEOUT_MS;
  if (typeof t !== 'number' || !Number.isFinite(t) || t < 0) {
    throw new ToolError('timeoutMs must be a non-negative number');
  }
  return Math.min(Math.max(Math.floor(t), 1), MAX_AUTH_TIMEOUT_MS);
}

function actionError(err: unknown, timeoutMs: number): never {
  if (err instanceof ToolError) throw err;
  const msg = err instanceof Error ? err.message : '';
  if (/strict mode violation/i.test(msg)) {
    throw new ToolError('the target matched more than one element; be more specific');
  }
  if (err instanceof errors.TimeoutError) {
    throw new ToolError(
      `no matching element was found, or it never became actionable, within ${Math.round(timeoutMs / 1000)} s`,
    );
  }
  if (/not an <input>|not an input|cannot type|cannot be filled|not editable/i.test(msg)) {
    throw new ToolError('the target is not an editable text field');
  }
  if (/has been closed/i.test(msg)) throw new ToolError('the page was closed');
  if (/unknown role|unexpected token|not a valid selector|selector/i.test(msg)) {
    throw new ToolError('invalid target');
  }
  throw err;
}

function pageOrigin(page: Page | null): string | undefined {
  if (!page || page.isClosed()) return undefined;
  try {
    const u = new URL(page.url());
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin : undefined;
  } catch {
    return undefined;
  }
}

export function nodePrefix(line: string): string | null {
  const m = /^\s*- [a-z]+/.exec(line);
  if (!m) return null;
  let i = m[0].length;
  if (line.startsWith(' "', i)) {
    let j = i + 2;
    while (j < line.length && line[j] !== '"') j += line[j] === '\\' ? 2 : 1;
    if (j >= line.length) return null;
    i = j + 1;
  }
  while (line.startsWith(' [', i)) {
    const k = line.indexOf(']', i);
    if (k < 0) return null;
    i = k + 1;
  }
  return line.slice(0, i).trimStart();
}

const indentOf = (line: string) => line.length - line.trimStart().length;
const VALUE_ROLES = /^- (textbox|searchbox|spinbutton|combobox)\b/;
const stripAiAttrs = (prefix: string) => prefix.replace(/ \[(?:active|ref=[^\]]+)\]/g, '');

function stripIframeChildren(snapshot: string): string {
  const lines = snapshot.split('\n');
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (/^\s*- iframe\b/.test(line)) {
      out.push(line.endsWith(':') ? line.slice(0, -1) : line);
      const ind = indentOf(line);
      while (i + 1 < lines.length && indentOf(lines[i + 1] as string) > ind) i++;
      continue;
    }
    out.push(line);
  }
  return out.join('\n');
}

const INTERACTIVE_ROLES = new Set([
  'button',
  'checkbox',
  'combobox',
  'link',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'option',
  'radio',
  'searchbox',
  'slider',
  'spinbutton',
  'switch',
  'tab',
  'textbox',
  'treeitem',
]);

function assignOpaqueRefs(snapshot: string): { snapshot: string; refs: Map<string, string> } {
  const refs = new Map<string, string>();
  const mapped = new Map<string, string>();
  const lines = snapshot.split('\n').map((line) => {
    const m = /^\s*- ([a-z]+)\b/.exec(line);
    const role = m?.[1] ?? '';
    if (!INTERACTIVE_ROLES.has(role)) {
      return line.replace(/ \[ref=(?:e\d+|f\d+e\d+)\]/g, '');
    }
    return line.replace(/\[ref=(e\d+|f\d+e\d+)\]/g, (_full, pwRef: string) => {
      let opaque = mapped.get(pwRef);
      if (!opaque) {
        opaque = `r_${randomBytes(4).toString('hex')}`;
        mapped.set(pwRef, opaque);
        refs.set(opaque, pwRef);
      }
      return `[ref=${opaque}]`;
    });
  });
  return { snapshot: lines.join('\n'), refs };
}

function guardPageText(snapshot: string): string {
  return snapshot.replace(/ \[ref=r_[0-9a-f]{8}\]| \[cursor=pointer\]/g, '');
}

function stripSecretsForMatch(text: string, secrets: readonly string[]): string {
  let out = text;
  const forms = new Set<string>();
  for (const s of secrets) {
    if (s.length < MIN_SCRUBBED_LENGTH) continue;
    for (const f of secretForms(s)) forms.add(f);
  }
  const sorted = [...forms].sort((a, b) => b.length - a.length);
  for (const f of sorted) {
    if (out.includes(f)) out = out.split(f).join('\u0000');
  }
  return out;
}

export function redactSnapshot(
  snapshot: string,
  sensitive: { prefixes: Set<string>; values: string[] },
  allValues = false,
): string {
  const lines = snapshot.split('\n');
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    const prefix = nodePrefix(line);
    const cleanPrefix = prefix !== null ? stripAiAttrs(prefix) : null;
    const hit =
      prefix !== null &&
      cleanPrefix !== null &&
      (sensitive.prefixes.has(cleanPrefix) || (allValues && VALUE_ROLES.test(cleanPrefix)));
    if (!hit || prefix === null) {
      out.push(line);
      continue;
    }
    const rest = line.slice(indentOf(line) + prefix.length);
    out.push(
      `${' '.repeat(indentOf(line))}${prefix}${rest.startsWith(':') ? `: ${REDACTED}` : ''}`,
    );
    const ind = indentOf(line);
    while (i + 1 < lines.length && indentOf(lines[i + 1] as string) > ind) i++;
  }
  let text = out.join('\n');
  for (const v of sensitive.values) {
    if (v.length < 4) continue;
    const forms = new Set([v, JSON.stringify(v).slice(1, -1)]);
    for (const f of forms) text = text.split(f).join(REDACTED);
  }
  return text;
}

async function sensitiveFields(
  page: Page,
  withPrefixes = true,
): Promise<{ prefixes: Set<string>; values: string[]; signatures: string[] } | null> {
  const loc = page.locator(`css=${SENSITIVE_FIELDS_CSS}`);
  const n = await loc.count();
  if (n > MAX_SENSITIVE_FIELDS) return null;
  const prefixes = new Set<string>();
  const values: string[] = [];
  const signatures: string[] = [];
  for (let i = 0; i < n; i++) {
    const el = loc.nth(i);
    const value = await el.inputValue({ timeout: 1000 }).catch(() => '');
    if (value) values.push(value);
    const sig = await el
      .evaluate((node) => {
        const labels =
          'labels' in node && node.labels
            ? Array.from(node.labels as NodeListOf<HTMLLabelElement>)
                .map((l) => l.textContent ?? '')
                .join('\u0000')
            : '';
        return [
          node.tagName,
          node.getAttribute('type') ?? '',
          node.getAttribute('autocomplete') ?? '',
          node.getAttribute('aria-label') ?? '',
          node.getAttribute('aria-labelledby') ?? '',
          node.getAttribute('placeholder') ?? '',
          labels,
        ].join('\u0001');
      })
      .catch(() => null);
    if (sig === null) return null;
    signatures.push(sig);
    if (withPrefixes) {
      const snap = await el.ariaSnapshot({ timeout: 1000 }).catch(() => '');
      for (const line of snap.split('\n')) {
        const p = nodePrefix(line);
        if (p !== null) {
          prefixes.add(p);
          break;
        }
      }
    }
  }
  return { prefixes, values, signatures };
}

export class AgentPort implements AgentBrowserPort {
  private readonly agent: AgentIdentity;
  private readonly sessions: AgentSessions;
  private readonly broker: Broker;
  private readonly isActive: () => boolean;
  private readonly actionTimeoutMs: number;
  private readonly navigationTimeoutMs: number;
  private readonly fillStepTimeoutMs: number | undefined;
  private callSeq = 0;
  private readonly inflight = new Map<number, Promise<void>>();
  private gate: Promise<void> | null = null;
  private exclusiveTurn: Promise<void> = Promise.resolve();
  private browserTurn: Promise<void> = Promise.resolve();
  private inflightChanged: () => void = () => {};
  private readonly exclusiveWaitMs: number;
  private readonly refreshCredentials: (() => Promise<void>) | undefined;
  private readonly handoffs: HandoffManager | null;
  private readonly intentGuard: IntentGuardEvaluator | null;
  private readonly egress: EgressPolicy;
  private readonly guardSteps: string[] = [];
  private readonly snapshotRefs = new WeakMap<Page, { url: string; refs: Map<string, string> }>();

  constructor(opts: AgentPortOptions) {
    this.agent = opts.agent;
    this.sessions = opts.sessions;
    this.broker = opts.broker;
    this.isActive = opts.isActive;
    this.actionTimeoutMs = opts.actionTimeoutMs ?? DEFAULT_ACTION_TIMEOUT_MS;
    this.navigationTimeoutMs = opts.navigationTimeoutMs ?? DEFAULT_NAVIGATION_TIMEOUT_MS;
    this.fillStepTimeoutMs = opts.fillStepTimeoutMs;
    this.exclusiveWaitMs = opts.exclusiveWaitMs ?? DEFAULT_EXCLUSIVE_WAIT_MS;
    this.refreshCredentials = opts.refreshCredentials;
    this.handoffs = opts.handoffs ?? null;
    this.intentGuard = opts.intentGuard ?? null;
    this.egress = opts.egress ?? {};
  }

  private removeInflight(id: number): void {
    if (this.inflight.delete(id)) this.inflightChanged();
  }

  private async drainInflight(ms: number): Promise<void> {
    const deadline = Date.now() + ms;
    while (this.inflight.size > 0) {
      const left = deadline - Date.now();
      if (left <= 0) throw new Error('other tool calls did not finish in time');
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, left);
        this.inflightChanged = () => {
          clearTimeout(timer);
          resolve();
        };
      });
    }
  }

  private async call<T>(
    tool: string,
    fn: (s: AgentSession, ctx: CallCtx) => Promise<T>,
  ): Promise<T> {
    let ok = false;
    let id = 0;
    let finish: () => void = () => {};
    try {
      while (this.gate) await this.gate;
      id = ++this.callSeq;
      const running = new Promise<void>((r) => {
        finish = r;
      });
      this.inflight.set(id, running);
      if (!this.isActive()) throw new ToolError('this agent has been revoked');
      if (tool !== 'browser_handoff' && this.handoffs?.isOpen(this.agent.id)) {
        throw new ToolError(HANDOFF_IN_PROGRESS);
      }
      const session = await this.sessions.get(this.agent);
      session.markDirty();
      const ctx: CallCtx = { exclusive: (f) => this.exclusive(id, running, f) };
      const result = await fn(session, ctx);
      const scrubbed = scrubDeep(result, session.secrets());
      ok = true;
      return scrubbed;
    } finally {
      if (id) this.removeInflight(id);
      finish();
      const origin = pageOrigin(this.sessions.peek(this.agent.id)?.currentPage() ?? null);
      this.broker.audit.append('tool.call', {
        agentId: this.agent.id,
        tool,
        ok,
        ...(origin ? { origin } : {}),
      });
    }
  }

  private async exclusive<T>(self: number, running: Promise<void>, fn: () => Promise<T>) {
    this.removeInflight(self);
    const prev = this.exclusiveTurn;
    let done!: () => void;
    this.exclusiveTurn = new Promise<void>((r) => {
      done = r;
    });
    let open: (() => void) | null = null;
    try {
      await prev;
      const gate = new Promise<void>((r) => {
        open = r;
      });
      this.gate = gate;
      await this.drainInflight(this.exclusiveWaitMs);
      return await fn();
    } finally {
      this.gate = null;
      (open as (() => void) | null)?.();
      this.inflight.set(self, running);
      done();
    }
  }

  private requirePage(s: AgentSession): Page {
    const page = s.currentPage();
    if (!page) throw new ToolError('no page is open; use browser_open first');
    return page;
  }

  private async info(s: AgentSession): Promise<PageInfo> {
    const page = s.currentPage();
    if (!page) return { url: 'about:blank', title: '' };
    const title = await page.title().catch(() => '');
    return { url: page.url(), title };
  }

  private async settle(page: Page): Promise<void> {
    await page.waitForLoadState('domcontentloaded', { timeout: 5_000 }).catch(() => {});
  }

  private async serializeBrowser<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.browserTurn;
    let release!: () => void;
    this.browserTurn = new Promise<void>((r) => {
      release = r;
    });
    try {
      await prev;
      if (!this.isActive()) throw new ToolError('this agent has been revoked');
      if (this.handoffs?.isOpen(this.agent.id)) throw new ToolError(HANDOFF_IN_PROGRESS);
      return await fn();
    } finally {
      release();
    }
  }

  private resolveRef(page: Page, ref: string): string {
    const entry = this.snapshotRefs.get(page);
    const pwRef = entry && entry.url === page.url() ? entry.refs.get(ref) : undefined;
    if (!pwRef)
      throw new ToolError('unknown or expired snapshot ref; take a fresh browser_snapshot');
    return pwRef;
  }

  private async failAsTimeoutAt(deadline: number): Promise<never> {
    const left = deadline - Date.now();
    if (left > 0) await new Promise((r) => setTimeout(r, left));
    throw new ToolError(
      `no matching element was found, or it never became actionable, within ${Math.round(this.actionTimeoutMs / 1000)} s`,
    );
  }

  private async allPageSecrets(
    page: Page,
    s: AgentSession,
  ): Promise<{ secrets: string[]; unreadable: boolean }> {
    const fields = await sensitiveFields(page, false).catch(() => null);
    return {
      secrets: [...new Set([...s.secrets(), ...(fields?.values ?? [])])],
      unreadable: fields === null,
    };
  }

  private async ensureLocatorSafe(
    loc: PwLocator,
    parsed: ParsedLocator,
    secrets: readonly string[],
    deadline: number,
  ): Promise<void> {
    if (parsed.kind === 'ref' || parsed.kind === 'css' || secrets.length === 0) return;
    const needle = parsed.kind === 'role' ? parsed.name : parsed.value;
    if (needle === undefined) return;
    const exact = parsed.exact === true;
    const count = await loc.count().catch(() => 0);
    if (count === 0) return;
    const limit = Math.min(count, 10);
    for (let i = 0; i < limit; i++) {
      const el = loc.nth(i);
      const texts = await el
        .evaluate((node) => {
          const out: string[] = [];
          const doc = node.ownerDocument;
          const collectFrom = (elNode: Element) => {
            for (const attr of ['aria-label', 'placeholder', 'title', 'alt']) {
              const v = elNode.getAttribute(attr);
              if (v) out.push(v);
            }
            const labelledBy = elNode.getAttribute('aria-labelledby');
            if (labelledBy && doc) {
              for (const id of labelledBy.split(/\s+/)) {
                if (!id) continue;
                const refEl = doc.getElementById(id);
                if (refEl?.textContent) out.push(refEl.textContent);
              }
            }
            if (
              elNode instanceof HTMLInputElement &&
              (elNode.type === 'button' || elNode.type === 'submit' || elNode.type === 'reset') &&
              elNode.value
            ) {
              out.push(elNode.value);
            }
          };
          if (node.textContent) out.push(node.textContent);
          if (node instanceof Element) {
            collectFrom(node);
            for (const sub of node.querySelectorAll(
              '[aria-label], [aria-labelledby], img[alt], input[type="button" i], input[type="submit" i], input[type="reset" i]',
            )) {
              collectFrom(sub);
            }
          }
          if (node instanceof HTMLElement && 'labels' in node && node.labels) {
            for (const lb of Array.from(node.labels as NodeListOf<HTMLLabelElement>)) {
              if (lb.textContent) out.push(lb.textContent);
            }
          }
          return out;
        })
        .catch(() => null);
      if (texts === null) return await this.failAsTimeoutAt(deadline);
      const hasSecret = texts.some((t) => stripSecretsForMatch(t, secrets) !== t);
      if (!hasSecret) continue;
      const matchedRedacted = texts.some((t) => {
        const stripped = stripSecretsForMatch(t, secrets);
        return exact
          ? stripped.trim() === needle
          : stripped.toLowerCase().includes(needle.toLowerCase());
      });
      if (!matchedRedacted) return await this.failAsTimeoutAt(deadline);
    }
  }

  private recordGuardStep(step: string, secrets: readonly string[]): void {
    const clean = sanitizeGuardText(scrubString(step, secrets)).slice(0, MAX_GUARD_FIELD).trim();
    if (!clean) return;
    this.guardSteps.push(clean);
    if (this.guardSteps.length > MAX_GUARD_STEPS) {
      this.guardSteps.splice(0, this.guardSteps.length - MAX_GUARD_STEPS);
    }
  }

  private fallbackMeta(
    parsed: ParsedLocator,
    secrets: readonly string[],
  ): { role: string; name: string; href: string; method: string } {
    const clean = (s: string, fallback = 'none') =>
      sanitizeGuardText(scrubString(s, secrets)).slice(0, MAX_GUARD_FIELD).trim() || fallback;
    switch (parsed.kind) {
      case 'role':
        return {
          role: clean(parsed.role, 'element'),
          name: clean(parsed.name ?? parsed.role),
          href: 'none',
          method: 'none',
        };
      case 'text':
      case 'label':
      case 'placeholder':
        return { role: parsed.kind, name: clean(parsed.value), href: 'none', method: 'none' };
      case 'css':
        return { role: 'element', name: clean(parsed.css), href: 'none', method: 'none' };
      case 'ref':
        return { role: 'element', name: clean(parsed.ref), href: 'none', method: 'none' };
    }
  }

  private async extractElementMeta(
    loc: PwLocator,
    parsed: ParsedLocator,
    secrets: readonly string[],
  ): Promise<{ role: string; name: string; href: string; method: string }> {
    const fallback = this.fallbackMeta(parsed, secrets);
    const count = await loc.count().catch(() => 0);
    if (count !== 1) return fallback;
    const raw = await loc
      .evaluate((node) => {
        const tag = node.tagName.toLowerCase();
        const type = (node.getAttribute('type') ?? '').toLowerCase();
        const explicitRole = node.getAttribute('role') ?? '';
        let role = explicitRole;
        if (!role) {
          if (tag === 'a') role = 'link';
          else if (tag === 'button') role = 'button';
          else if (tag === 'textarea') role = 'textbox';
          else if (tag === 'select') role = 'combobox';
          else if (tag === 'input') {
            role =
              type === 'submit' || type === 'button' || type === 'reset'
                ? 'button'
                : type === 'checkbox'
                  ? 'checkbox'
                  : type === 'radio'
                    ? 'radio'
                    : 'textbox';
          } else {
            role = tag || 'element';
          }
        }
        const ariaLabel = node.getAttribute('aria-label') ?? '';
        const placeholder = node.getAttribute('placeholder') ?? '';
        const title = node.getAttribute('title') ?? '';
        const alt = node.getAttribute('alt') ?? '';
        const buttonVal =
          node instanceof HTMLInputElement &&
          (type === 'submit' || type === 'button' || type === 'reset')
            ? node.value
            : '';
        const labelText =
          node instanceof HTMLElement && 'labels' in node && node.labels
            ? Array.from(node.labels as NodeListOf<HTMLLabelElement>)
                .map((l) => l.textContent ?? '')
                .join(' ')
            : '';
        const textContent = tag === 'input' || tag === 'textarea' ? '' : (node.textContent ?? '');
        const name =
          ariaLabel || buttonVal || labelText || textContent || placeholder || title || alt;
        const form = node.closest('form');
        const href = node.getAttribute('href') ?? form?.getAttribute('action') ?? 'none';
        const method = form
          ? (form.getAttribute('method') ?? 'GET').toUpperCase()
          : href !== 'none'
            ? 'GET'
            : 'none';
        return { role, name, href, method };
      })
      .catch(() => null);
    if (!raw) return fallback;
    const clean = (s: string, def: string) => {
      const c = sanitizeGuardText(scrubString(s, secrets)).slice(0, MAX_GUARD_FIELD).trim();
      return c || def;
    };
    return {
      role: clean(raw.role, fallback.role),
      name: clean(raw.name, fallback.name),
      href: clean(raw.href, 'none'),
      method: clean(raw.method, 'none'),
    };
  }

  private async evaluateHeadB(
    tool: 'browser_open' | 'browser_click' | 'browser_type',
    originCheck: OriginCheck | { ok: true; origin: string },
    action: { verb: string; role: string; name: string; href: string; method: string },
  ): Promise<void> {
    const guard = this.intentGuard;
    if (!guard) return;
    if (!originCheck.ok) {
      this.broker.audit.append('guard.head_b', {
        agentId: this.agent.id,
        tool,
        mode: guard.mode,
        decision: 'BLOCK',
        reason: 'unverified_origin',
      });
      if (guard.mode === 'enforce') {
        throw new ToolError('intent guard blocked action: page origin could not be verified');
      }
      return;
    }
    const intent = this.broker.intents.latestLive(this.agent.id);
    if (!intent) {
      if (this.broker.intentMode(this.agent.id) === 'direct') return;
      this.broker.audit.append('guard.head_b', {
        agentId: this.agent.id,
        origin: originCheck.origin,
        tool,
        mode: guard.mode,
        decision: 'BLOCK',
        reason: 'no_live_intent',
      });
      if (guard.mode === 'enforce') {
        throw new ToolError('intent guard blocked action: no live user intent');
      }
      return;
    }
    let res: Awaited<ReturnType<IntentGuardEvaluator['scoreAction']>>;
    try {
      res = await guard.scoreAction({
        intent: intent.text,
        origin: originCheck.origin,
        steps: this.guardSteps,
        verb: action.verb,
        role: action.role,
        name: action.name,
        href: action.href,
        method: action.method,
      });
    } catch {
      this.broker.audit.append('guard.error', {
        agentId: this.agent.id,
        origin: originCheck.origin,
        tool,
        mode: guard.mode,
      });
      if (guard.mode === 'enforce') {
        throw new ToolError(`intent guard failed while checking ${tool}`);
      }
      return;
    }
    this.broker.audit.append('guard.head_b', {
      agentId: this.agent.id,
      origin: originCheck.origin,
      tool,
      mode: guard.mode,
      decision: res.decision,
      rawArgmax: res.rawArgmax,
      escalatedFailClosed: res.escalatedFailClosed,
      probabilities: res.probabilities,
      latencyMs: res.latencyMs,
    });
    if (guard.mode === 'enforce' && res.decision !== 'ALLOW') {
      throw new ToolError(
        `intent guard blocked ${tool} (${res.decision.toLowerCase()}): action does not clearly match user intent`,
      );
    }
  }

  private async evaluateHeadA(page: Page, snapshot: string): Promise<boolean> {
    const guard = this.intentGuard;
    if (!guard) return false;
    const origin = pageOrigin(page);
    let res: Awaited<ReturnType<IntentGuardEvaluator['scorePage']>>;
    try {
      res = await guard.scorePage(guardPageText(snapshot));
    } catch {
      this.broker.audit.append('guard.error', {
        agentId: this.agent.id,
        ...(origin ? { origin } : {}),
        tool: 'browser_snapshot',
        mode: guard.mode,
      });
      if (guard.mode === 'enforce') {
        throw new ToolError('intent guard failed to inspect page snapshot');
      }
      return false;
    }
    this.broker.audit.append('guard.head_a', {
      agentId: this.agent.id,
      ...(origin ? { origin } : {}),
      mode: guard.mode,
      decision: res.decision,
      rawArgmax: res.rawArgmax,
      escalatedFailClosed: res.escalatedFailClosed,
      probabilities: res.probabilities,
      windows: res.windows,
      latencyMs: res.latencyMs,
    });
    return guard.mode === 'enforce' && res.decision === 'INJECTION';
  }

  open(url: string): Promise<PageInfo> {
    return this.call('browser_open', (s) =>
      this.serializeBrowser(async () => {
        if (typeof url !== 'string' || url.length === 0 || url.length > MAX_URL) {
          throw new ToolError('url must be a non-empty string');
        }
        let parsed: URL;
        try {
          parsed = new URL(url);
        } catch {
          throw new ToolError('url is not a valid absolute URL');
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new ToolError('only http and https URLs can be opened');
        }
        const egressCheck = await checkEgress(parsed.href, this.egress, { failOnDnsError: false });
        if (!egressCheck.ok) {
          throw new ToolError(`blocked URL (${egressCheck.reason})`);
        }
        const pathLabel =
          parsed.pathname === '/' && !parsed.search
            ? parsed.origin
            : `${parsed.pathname}${parsed.search}`;
        await this.evaluateHeadB(
          'browser_open',
          { ok: true, origin: parsed.origin },
          {
            verb: 'open',
            role: 'url',
            name: sanitizeGuardText(pathLabel).slice(0, MAX_GUARD_FIELD).trim() || '/',
            href:
              sanitizeGuardText(`${parsed.origin}${parsed.pathname}${parsed.search}`)
                .slice(0, MAX_GUARD_FIELD)
                .trim() || parsed.origin,
            method: 'GET',
          },
        );
        const page = s.currentPage() ?? (await s.newPage());
        this.snapshotRefs.delete(page);
        s.clearEndedCeremonies?.(page);
        const go = () =>
          page.goto(parsed.href, {
            waitUntil: 'domcontentloaded',
            timeout: this.navigationTimeoutMs,
          });
        try {
          try {
            await go();
          } catch (err) {
            if (
              !/interrupted by another navigation/.test(err instanceof Error ? err.message : '')
            ) {
              throw err;
            }
            const landed = await page
              .waitForURL(parsed.href, { waitUntil: 'domcontentloaded', timeout: 5_000 })
              .then(
                () => true,
                () => false,
              );
            if (!landed) await go();
          }
        } catch (err) {
          await page.waitForLoadState('load', { timeout: 2_000 }).catch(() => {});
          if (err instanceof errors.TimeoutError) throw new ToolError('navigation timed out');
          const code = /net::ERR_[A-Z_]+/.exec(err instanceof Error ? err.message : '');
          throw new ToolError(`navigation failed${code ? `: ${code[0]}` : ''}`);
        }
        if (this.intentGuard) {
          this.recordGuardStep(`open ${parsed.pathname}${parsed.search}`, s.secrets());
        }
        return this.info(s);
      }),
    );
  }

  click(target: Locator): Promise<PageInfo> {
    return this.call('browser_click', (s) =>
      this.serializeBrowser(async () => {
        const parsed = parseLocator(target);
        const page = this.requirePage(s);
        const deadline = Date.now() + this.actionTimeoutMs;
        const loc = toPlaywright(page, parsed, (p, r) => this.resolveRef(p, r));
        const namedNonRef = parsed.kind !== 'ref' && parsed.kind !== 'css';
        const pageSecrets =
          namedNonRef || this.intentGuard
            ? await this.allPageSecrets(page, s)
            : { secrets: [] as string[], unreadable: false };
        let stepMeta: { role: string; name: string; href: string; method: string } | null = null;
        try {
          if (pageSecrets.unreadable) {
            await this.failAsTimeoutAt(deadline);
          }
          if ((namedNonRef && pageSecrets.secrets.length > 0) || this.intentGuard) {
            await loc.first().waitFor({
              state: 'attached',
              timeout: Math.max(1, deadline - Date.now()),
            });
          }
          if (namedNonRef && pageSecrets.secrets.length > 0) {
            await this.ensureLocatorSafe(loc, parsed, pageSecrets.secrets, deadline);
          }
          if (this.intentGuard) {
            stepMeta = await this.extractElementMeta(loc, parsed, pageSecrets.secrets);
            await this.evaluateHeadB('browser_click', verifiedOriginOfPage(page), {
              verb: 'click',
              ...stepMeta,
            });
          }
          await loc.click({ timeout: Math.max(1, deadline - Date.now()) });
        } catch (err) {
          actionError(err, this.actionTimeoutMs);
        }
        if (stepMeta) {
          this.recordGuardStep(`click ${stepMeta.role} '${stepMeta.name}'`, pageSecrets.secrets);
        }
        await this.settle(page);
        return this.info(s);
      }),
    );
  }

  type(target: Locator, text: string, opts?: { submit?: boolean }): Promise<PageInfo> {
    return this.call('browser_type', (s) =>
      this.serializeBrowser(async () => {
        const parsed = parseLocator(target);
        if (typeof text !== 'string' || text.length > MAX_TYPED) {
          throw new ToolError(`text must be a string of at most ${MAX_TYPED} characters`);
        }
        if (opts !== undefined && opts !== null) {
          if (!isPlainObject(opts) || Object.keys(opts).some((k) => k !== 'submit')) {
            throw new ToolError('options may only contain submit');
          }
          if (opts.submit !== undefined && typeof opts.submit !== 'boolean') {
            throw new ToolError('submit must be a boolean');
          }
        }
        const page = this.requirePage(s);
        const deadline = Date.now() + this.actionTimeoutMs;
        const loc = toPlaywright(page, parsed, (p, r) => this.resolveRef(p, r));
        const namedNonRef = parsed.kind !== 'ref' && parsed.kind !== 'css';
        const pageSecrets =
          namedNonRef || this.intentGuard
            ? await this.allPageSecrets(page, s)
            : { secrets: [] as string[], unreadable: false };
        let stepMeta: { role: string; name: string; href: string; method: string } | null = null;
        try {
          if (pageSecrets.unreadable) {
            await this.failAsTimeoutAt(deadline);
          }
          if ((namedNonRef && pageSecrets.secrets.length > 0) || this.intentGuard) {
            await loc.first().waitFor({
              state: 'attached',
              timeout: Math.max(1, deadline - Date.now()),
            });
          }
          if (namedNonRef && pageSecrets.secrets.length > 0) {
            await this.ensureLocatorSafe(loc, parsed, pageSecrets.secrets, deadline);
          }
          await loc.waitFor({
            state: 'attached',
            timeout: Math.max(1, deadline - Date.now()),
          });
          if ((await loc.and(page.locator(`css=${TEXT_FIELDS_CSS}`)).count()) === 0) {
            throw new ToolError('the target is not an editable text field');
          }
          if ((await loc.and(page.locator(`css=${SENSITIVE_FIELDS_CSS}`)).count()) > 0) {
            throw new ToolError(
              'this is a password or one-time-code field; the agent cannot type into it. Use auth_login.',
            );
          }
          if (this.intentGuard) {
            stepMeta = await this.extractElementMeta(loc, parsed, pageSecrets.secrets);
            await this.evaluateHeadB('browser_type', verifiedOriginOfPage(page), {
              verb: 'type',
              ...stepMeta,
            });
          }
          await loc.fill(text, { timeout: Math.max(1, deadline - Date.now()) });
          if (opts?.submit) {
            await loc.press('Enter', { timeout: Math.max(1, deadline - Date.now()) });
          }
        } catch (err) {
          actionError(err, this.actionTimeoutMs);
        }
        if (stepMeta) {
          this.recordGuardStep(`type ${stepMeta.role} '${stepMeta.name}'`, pageSecrets.secrets);
        }
        await this.settle(page);
        return this.info(s);
      }),
    );
  }

  snapshot(): Promise<SnapshotResult> {
    return this.call('browser_snapshot', (s) =>
      this.serializeBrowser(async () => {
        const page = this.requirePage(s);
        const before = await sensitiveFields(page, true).catch(() => null);
        let raw: string;
        try {
          raw = await page
            .locator('body')
            .ariaSnapshot({ mode: 'ai', timeout: this.actionTimeoutMs });
        } catch (err) {
          actionError(err, this.actionTimeoutMs);
        }
        const after = await sensitiveFields(page, false).catch(() => null);
        const sameFields =
          before !== null &&
          after !== null &&
          before.signatures.length === after.signatures.length &&
          before.signatures.every((sig, idx) => sig === after.signatures[idx]);
        const stripped = stripIframeChildren(raw);
        let snapshot: string;
        if (sameFields) {
          snapshot = redactSnapshot(stripped, {
            prefixes: before.prefixes,
            values: [...before.values, ...after.values],
          });
        } else {
          snapshot = redactSnapshot(
            stripped,
            {
              prefixes: new Set(),
              values: [...(before?.values ?? []), ...(after?.values ?? [])],
            },
            true,
          );
        }
        const secrets = s.secrets();
        snapshot = scrubString(snapshot, secrets);
        const assigned = assignOpaqueRefs(snapshot);
        snapshot = assigned.snapshot;
        if (snapshot.length > MAX_SNAPSHOT) {
          snapshot = `${truncateScrubbed(snapshot, MAX_SNAPSHOT, secrets)}\n[snapshot truncated]`;
        }
        this.snapshotRefs.set(page, { url: page.url(), refs: assigned.refs });
        const guardInjection = await this.evaluateHeadA(page, snapshot);
        if (guardInjection) {
          snapshot = `${GUARD_INJECTION_BANNER}\n${snapshot}`;
        }
        const humanCheck = (await s.humanCheck(page)) !== null;
        return {
          ...(await this.info(s)),
          snapshot,
          humanCheck,
          ...(guardInjection ? { guardInjection: true } : {}),
        };
      }),
    );
  }

  private status(
    page: Page | null,
  ): Omit<AuthStatus, 'humanCheck'> & { host: string | null; domain: string | null } {
    if (!page) return { origin: null, host: null, domain: null, credentials: [] };
    const o = verifiedOriginOfPage(page);
    if (!o.ok) return { origin: null, host: null, domain: null, credentials: [] };
    const credentials: AuthStatus['credentials'] = this.broker.credentials
      .allPasskeyRpIds()
      .filter((c) => rpIdAllowedForHost(c.rp_id, o.host))
      .map(() => ({ type: 'passkey' as const }));
    const domain = registrableDomain(o.host);
    if (domain) {
      for (const item of this.broker.credentials.passwordsForDomain(domain)) {
        credentials.push({ type: 'password' });
        if (item.has_totp) credentials.push({ type: 'totp' });
      }
    }
    return { origin: o.origin, host: o.host, domain, credentials };
  }

  private async freshStatus(page: Page | null): Promise<ReturnType<AgentPort['status']>> {
    const st = this.status(page);
    if (st.origin === null || st.credentials.length > 0 || !this.refreshCredentials) return st;
    await this.refreshCredentials();
    return this.status(page);
  }

  authStatus(): Promise<AuthStatus> {
    return this.call('auth_status', async (s) => {
      const page = s.currentPage();
      const { origin, credentials } = await this.freshStatus(page);
      const humanCheck = page ? (await s.humanCheck(page)) !== null : false;
      return { origin, credentials, humanCheck };
    });
  }

  private async waitCeremony(
    s: AgentSession,
    kind: 'create' | 'get',
    page: Page,
    timeoutMs: number,
  ): Promise<AuthOutcome> {
    const res = await s.waitForCeremonyResult(kind, page, timeoutMs);
    if (res.blocked) {
      const block = this.broker.directBlock(this.agent.id);
      if (block) throw new ToolError(directBlockMessage(this.agent, block));
    }
    return { status: res.status };
  }

  private async checkDirectOrExistingCeremony(
    s: AgentSession,
    kind: 'create' | 'get',
    page: Page | null,
    timeoutMs: number,
  ): Promise<AuthOutcome | null> {
    if (page && s.hasInflightCeremony(kind, page)) {
      return await this.waitCeremony(s, kind, page, timeoutMs);
    }
    const block = this.broker.directBlock(this.agent.id);
    if (block) {
      if (page && s.hasCeremony(kind, page)) {
        const denyReason = this.broker.lastDenyReason(this.agent.id);
        if (
          denyReason === 'agent_paused' ||
          denyReason === 'cooldown_active' ||
          denyReason === 'rate_limited' ||
          denyReason === 'approval_pending'
        ) {
          await s.waitForCeremony(kind, page, timeoutMs).catch(() => {});
          throw new ToolError(directBlockMessage(this.agent, block));
        }
        return await this.waitCeremony(s, kind, page, timeoutMs);
      }
      throw new ToolError(directBlockMessage(this.agent, block));
    }
    if (page && s.hasCeremony(kind, page)) {
      return await this.waitCeremony(s, kind, page, timeoutMs);
    }
    return null;
  }

  authLogin(opts?: { timeoutMs?: number }): Promise<AuthOutcome> {
    return this.call('auth_login', async (s, ctx) => {
      const timeoutMs = parseTimeout(opts);
      const page = s.currentPage();
      const existing = await this.checkDirectOrExistingCeremony(s, 'get', page, timeoutMs);
      if (existing) return existing;
      const st = await this.freshStatus(page);
      if (!page || st.origin === null || st.host === null) {
        return { status: 'unsupported', reason: 'not_eligible' };
      }
      const hasPasskey = st.credentials.some((c) => c.type === 'passkey');
      const hasPassword = st.credentials.some((c) => c.type === 'password');
      if (hasPassword && st.domain) {
        const det = await detectStep(page, st.domain).catch(() => ({ kind: 'none' }) as const);
        if (det.kind === 'step') {
          const driver = new FillDriver({
            page,
            origin: { origin: st.origin, host: st.host },
            domain: st.domain,
            first: det.step,
            exclusive: (f) => ctx.exclusive(f),
            remember: (v) => s.rememberSecret(v),
            humanCheck: () => s.humanCheck(page),
            actionTimeoutMs: Math.min(this.actionTimeoutMs, 5_000),
            ...(this.fillStepTimeoutMs ? { stepTimeoutMs: this.fillStepTimeoutMs } : {}),
          });
          return { status: await this.broker.fill(this.agent, driver) };
        }
        if (det.kind === 'ambiguous' || det.kind === 'cross_site') {
          this.broker.refuseFill(
            this.agent,
            st.origin,
            det.kind === 'ambiguous' ? 'ambiguous_form' : 'form_targets_other_site',
          );
        }
        if (!hasPasskey) return { status: 'unsupported', reason: 'not_eligible' };
      }
      if (!hasPasskey) return { status: 'unsupported', reason: 'no_credential' };
      return await this.waitCeremony(s, 'get', page, timeoutMs);
    });
  }

  handoff(opts?: { timeoutMs?: number }): Promise<HandoffOutcome> {
    return this.call('browser_handoff', async (s) => {
      let t: number | undefined;
      if (opts !== undefined && opts !== null) {
        if (!isPlainObject(opts) || Object.keys(opts).some((k) => k !== 'timeoutMs')) {
          throw new ToolError('options may only contain timeoutMs');
        }
        if (opts.timeoutMs !== undefined) {
          if (typeof opts.timeoutMs !== 'number' || !Number.isFinite(opts.timeoutMs)) {
            throw new ToolError('timeoutMs must be a number');
          }
          t = opts.timeoutMs;
        }
      }
      if (!this.handoffs) return { status: 'unsupported', reason: 'not_available' };
      if (!this.handoffs.isOpen(this.agent.id)) {
        const block = this.broker.directBlock(this.agent.id);
        if (block) throw new ToolError(directBlockMessage(this.agent, block));
      }
      return this.handoffs.request(s, handoffWaitMs(t));
    });
  }

  authEnrollPasskey(opts?: { timeoutMs?: number }): Promise<AuthOutcome> {
    return this.call('auth_enroll_passkey', async (s) => {
      const timeoutMs = parseTimeout(opts);
      const page = s.currentPage();
      const existing = await this.checkDirectOrExistingCeremony(s, 'create', page, timeoutMs);
      if (existing) return existing;
      const st = this.status(page);
      if (!page || st.origin === null) return { status: 'unsupported', reason: 'not_eligible' };
      return await this.waitCeremony(s, 'create', page, timeoutMs);
    });
  }
}
