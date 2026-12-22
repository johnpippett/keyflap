import { resolve } from 'node:path';
import {
  type AgentListing,
  hasUnsafeText,
  type IntentMode,
  type PasswordRow,
  parseTotpInput,
  siteDomain,
} from '@aab/core';
import { AdminCallError, adminCall } from '@aab/signer/admin-wire';
import type { AddressState } from '@aab/signer/approver-address';
import { claudeCodeSnippet, formatAgents, mcpAgentText, shellQuote } from '../agent.ts';
import type { Command } from '../args.ts';
import { formatPasswords, secretReader } from '../password.ts';
import {
  formatPreview,
  MAX_EXPORT_BYTES,
  parseExport,
  planImport,
  runImport,
} from '../password-import.ts';
import { formatPauseOutcome, formatResumeOutcome, type PauseOutcome } from '../pause.ts';
import { type FileOwner, realSystem, type System } from '../setup/system.ts';
import { addressRefusalText, clearApproverAddress, serviceAddressWords } from './address.ts';
import { requireServiceManager, type ServiceManager } from './manager.ts';
import { SERVICE_PATHS, type ServicePaths } from './paths.ts';

type Out = (text: string) => void;

export class ServiceCliError extends Error {}

function explain(err: unknown, socket: string, m: ServiceManager): never {
  if (err instanceof AdminCallError) {
    if (err.code === 'permission') {
      throw new ServiceCliError(
        `${socket} is root-only: run this with sudo (sudo keyflap …). Admin commands are not ` +
          'available to your user or its agents (docs/ISOLATION_PLAN.md D3).',
      );
    }
    if (err.code === 'unreachable') {
      throw new ServiceCliError(
        `the broker service isn't running (${err.message}). Check: ${m.statusCommand(['core', 'signer'], false)}`,
      );
    }
    throw new ServiceCliError(err.message);
  }
  throw err;
}

export async function serviceAddPassword(
  call: <T>(socket: string, op: string, params?: Record<string, unknown>) => Promise<T>,
  paths: Pick<ServicePaths, 'adminSocket' | 'signerAdminSocket'>,
  item: { site: string; username: string | null; password: string; totp?: string },
): Promise<{ id: string; domain: string }> {
  const domain = siteDomain(item.site);
  if (!domain) throw new ServiceCliError(`"${item.site}" has no registrable domain`);
  if (item.username !== null && (item.username.length > 256 || hasUnsafeText(item.username))) {
    throw new ServiceCliError('username must be at most 256 printable characters');
  }
  const totp = item.totp !== undefined ? parseTotpInput(item.totp) : undefined;
  const { itemId } = await call<{ itemId: string }>(paths.signerAdminSocket, 'item.store', {
    domain,
    password: item.password,
    ...(totp ? { totp } : {}),
  });
  try {
    return await call<{ id: string; domain: string }>(paths.adminSocket, 'password.register', {
      itemId,
      domain,
      username: item.username,
      hasTotp: totp !== undefined,
    });
  } catch (err) {
    await call(paths.signerAdminSocket, 'item.delete', { itemId }).catch(() => {});
    throw err;
  }
}

export async function serviceRemovePassword(
  call: <T>(socket: string, op: string, params?: Record<string, unknown>) => Promise<T>,
  paths: Pick<ServicePaths, 'adminSocket' | 'signerAdminSocket'>,
  id: string,
): Promise<boolean> {
  const res = await call<{ removed: boolean; signerRef?: string }>(
    paths.adminSocket,
    'password.remove',
    { id },
  );
  if (!res.removed) return false;
  if (res.signerRef) {
    await call(paths.signerAdminSocket, 'item.delete', { itemId: res.signerRef });
  }
  return true;
}

const adminCaller =
  (m: ServiceManager) =>
  async <T>(socket: string, op: string, params: Record<string, unknown> = {}) => {
    try {
      return await adminCall<T>(socket, op, params);
    } catch (err) {
      explain(err, socket, m);
    }
  };

interface CoreStatus {
  mode: string;
  mcpUrl: string | null;
  intentSocket: string;
  agents: number;
  passwords: number;
  passwordSource: string | null;
  signer: string;
  paused?: boolean;
  pausedAt?: number | null;
}

function mcpPortOf(status: CoreStatus): number {
  const port = status.mcpUrl ? Number(new URL(status.mcpUrl).port) : Number.NaN;
  return Number.isInteger(port) && port > 0 ? port : 8765;
}

function passwordExportOwner(sys: System): FileOwner {
  const { SUDO_UID, SUDO_GID, SUDO_USER } = sys.env;
  if (
    sys.uid !== 0 ||
    (SUDO_UID === undefined && SUDO_GID === undefined && SUDO_USER === undefined)
  ) {
    return { uid: sys.uid, gid: sys.gid };
  }
  const uid = Number(SUDO_UID);
  const gid = Number(SUDO_GID);
  if (
    !/^\d+$/.test(SUDO_UID ?? '') ||
    !/^\d+$/.test(SUDO_GID ?? '') ||
    uid === 0 ||
    uid >= 0xffffffff ||
    gid >= 0xffffffff
  ) {
    throw new ServiceCliError('cannot identify the user who ran sudo');
  }
  return { uid, gid };
}

export async function runServiceCommand(
  cmd: Command,
  out: Out,
  paths: ServicePaths = SERVICE_PATHS,
  m: ServiceManager = requireServiceManager(),
  sys: System = realSystem(),
): Promise<void> {
  const call = adminCaller(m);
  switch (cmd.kind) {
    case 'daemon':
      throw new ServiceCliError(
        `the broker runs as a system service here (${m.unit('core')}, ${m.unit('signer')}): ` +
          `use ${m.daemonHint}. \`keyflap daemon --unprotected\` is for a dev checkout.`,
      );
    case 'status': {
      const core = await call<CoreStatus>(paths.adminSocket, 'status');
      const signer = await call<{
        approvers: number;
        phoneLatched: boolean;
        sources: string[];
        address: AddressState;
        paused?: boolean;
        pausedAt?: number | null;
      }>(paths.signerAdminSocket, 'status');
      const address = serviceAddressWords(signer.address ?? { kind: 'unwatched' }, {
        sys,
        m,
        paths,
      });
      const paused = signer.paused === true || core.paused === true;
      const pausedAt = signer.pausedAt ?? core.pausedAt ?? null;
      const report = await call<{ text: string }>(paths.adminSocket, 'status.report', {
        json: cmd.json,
        paused,
        pausedAt,
      });
      if (cmd.json) {
        const parsed = JSON.parse(report.text) as Record<string, unknown>;
        out(
          `${JSON.stringify({ service: { core, signer }, ...parsed, paused, pausedAt }, null, 2)}\n`,
        );
        return;
      }
      out(
        [
          `Mode:        service (${m.unit('core')}, ${m.unit('signer')} under ${m.kind})`,
          `State:       ${paused ? `Paused${pausedAt !== null ? ` (since ${new Date(pausedAt).toISOString()})` : ''}` : 'Running'}`,
          `MCP:         ${core.mcpUrl}`,
          `Intents:     ${core.intentSocket}`,
          `Signer:      ${core.signer}`,
          `Phones:      ${signer.approvers} paired${signer.approvers === 0 ? ' (run: sudo keyflap approver pair)' : ''}`,
          `Address:     ${address.line}`,
          ...(address.fix ? [`             fix: ${address.fix}`] : []),
          '',
        ].join('\n'),
      );
      out(report.text);
      return;
    }
    case 'pause': {
      const signerRes = await call<{
        paused: true;
        pausedAt: number;
        alreadyPaused: boolean;
        grantsCleared: number;
      }>(paths.signerAdminSocket, 'broker.pause');
      let outcome: PauseOutcome;
      try {
        const coreRes = await adminCall<{
          agents: number;
          cookies: number;
          pages: number;
          grantsCleared: number;
          approvalsCancelled: number;
          handoffsEnded: number;
        }>(paths.adminSocket, 'broker.pause', { pausedAt: signerRes.pausedAt });
        outcome = {
          paused: true,
          pausedAt: signerRes.pausedAt,
          alreadyPaused: signerRes.alreadyPaused,
          grantsCleared: Math.max(signerRes.grantsCleared, coreRes.grantsCleared),
          approvalsCancelled: coreRes.approvalsCancelled,
          handoffsEnded: coreRes.handoffsEnded,
          agents: coreRes.agents,
          cookies: coreRes.cookies,
          pages: coreRes.pages,
        };
      } catch (err) {
        if (err instanceof AdminCallError && err.code === 'unreachable') {
          outcome = {
            paused: true,
            pausedAt: signerRes.pausedAt,
            alreadyPaused: signerRes.alreadyPaused,
            grantsCleared: signerRes.grantsCleared,
            approvalsCancelled: 0,
            handoffsEnded: 0,
            agents: 0,
            cookies: 0,
            pages: 0,
            coreUnreachable: true,
          };
        } else {
          explain(err, paths.adminSocket, m);
        }
      }
      out(formatPauseOutcome(outcome, cmd.json, 'sudo keyflap resume'));
      return;
    }
    case 'resume': {
      const signerRes = await call<{ paused: false; wasPaused: boolean }>(
        paths.signerAdminSocket,
        'broker.resume',
      );
      let offline = false;
      try {
        await adminCall<{ resumed: boolean }>(paths.adminSocket, 'broker.resume', {
          wasPaused: signerRes.wasPaused,
        });
      } catch (err) {
        if (err instanceof AdminCallError && err.code === 'unreachable') {
          offline = true;
        } else {
          explain(err, paths.adminSocket, m);
        }
      }
      out(
        formatResumeOutcome(
          { paused: false, wasPaused: signerRes.wasPaused, ...(offline ? { offline: true } : {}) },
          cmd.json,
        ),
      );
      return;
    }
    case 'password-source-add': {
      const { connectPasswordSource, cliPrompter } = await import(
        '../setup/password-source-flow.ts'
      );
      const { PasswordSourceError } = await import('./password-source.ts');
      const interactive = process.stdin.isTTY === true;
      const prompt = cliPrompter();
      try {
        await connectPasswordSource(
          { sys, paths, m },
          { prompt, out },
          {
            kind: cmd.source,
            ...(cmd.vault !== undefined ? { vault: cmd.vault } : {}),
            ...(cmd.bin !== undefined ? { bin: cmd.bin } : {}),
            interactive,
            yes: cmd.yes,
            confirmConnect: false,
          },
        );
      } catch (err) {
        if (err instanceof PasswordSourceError) {
          throw new ServiceCliError(err.fix ? `${err.message}\n  fix: ${err.fix}` : err.message);
        }
        throw err;
      } finally {
        prompt.close();
      }
      return;
    }
    case 'password-source-remove': {
      const { disconnectPasswordSource } = await import('../setup/password-source-flow.ts');
      const { PasswordSourceError } = await import('./password-source.ts');
      try {
        await disconnectPasswordSource({ sys, paths, m }, out);
      } catch (err) {
        if (err instanceof PasswordSourceError) {
          throw new ServiceCliError(err.fix ? `${err.message}\n  fix: ${err.fix}` : err.message);
        }
        throw err;
      }
      return;
    }
    case 'password-source-trust': {
      const { trustTool } = await import('./tool-trust.ts');
      trustTool(cmd.tool, out, { paths });
      return;
    }
    case 'policy-set': {
      const { text } = await call<{ text: string }>(paths.adminSocket, 'policy.set', {
        site: cmd.site,
        agent: cmd.agent,
        mode: cmd.mode,
        allowForMs: cmd.allowForMs,
        ...(cmd.sessionTtlMs !== undefined ? { sessionTtlMs: cmd.sessionTtlMs } : {}),
      });
      out(text);
      return;
    }
    case 'policy-list': {
      const { text } = await call<{ text: string }>(paths.adminSocket, 'policy.list', {
        agent: cmd.agent,
        json: cmd.json,
      });
      out(text);
      return;
    }
    case 'policy-remove': {
      const { text } = await call<{ text: string }>(paths.adminSocket, 'policy.remove', {
        site: cmd.site,
        agent: cmd.agent,
      });
      out(text);
      return;
    }
    case 'audit-verify': {
      const r = await call<{ text: string; intact: boolean }>(paths.adminSocket, 'audit.verify');
      out(r.text);
      if (!r.intact) throw new ServiceCliError('the audit hash chain is broken');
      return;
    }
    case 'audit-tail': {
      const { text } = await call<{ text: string }>(paths.adminSocket, 'audit.tail', {
        limit: cmd.limit,
        json: cmd.json,
      });
      out(text);
      return;
    }
    case 'agent-add': {
      const intentMode: IntentMode = cmd.intentMode ?? (cmd.host === 'mcp' ? 'direct' : 'hook');
      const agent = await call<{ id: string; name: string; token: string }>(
        paths.adminSocket,
        'agent.add',
        { name: cmd.name, ...(intentMode === 'direct' ? { intentMode } : {}) },
      );
      const status = await call<CoreStatus>(paths.adminSocket, 'status');
      if (cmd.host === 'mcp') {
        out(mcpAgentText(agent, mcpPortOf(status)));
        return;
      }
      if (cmd.host !== undefined && cmd.host !== 'claude-code') {
        const { agentAddedText } = await import('../agent.ts');
        const { codexText, hermesText } = await import('../host-config.ts');
        const service = { wrapper: paths.wrapper, hookDir: paths.hookDir };
        const o = { agent, dataDir: paths.hookDir, mcpPort: mcpPortOf(status), service };
        const body =
          cmd.host === 'hermes' ? hermesText({ ...o, owners: cmd.owners ?? [] }) : codexText(o);
        out([...agentAddedText(agent), body].join('\n'));
        return;
      }
      const hook = `${paths.wrapper} hook claude-code --agent ${shellQuote(agent.id)} --service`;
      const { mcp, settings } = claudeCodeSnippet(agent, paths.hookDir, mcpPortOf(status), {
        hookCommand: hook,
      });
      out(
        [
          `Added agent "${agent.name}" (id ${agent.id}).`,
          '',
          'Agent token (shown once; the broker keeps only its hash):',
          '',
          `  ${agent.token}`,
          '',
          "The token is the agent's own identity for the MCP endpoint. It is NOT the host token,",
          'and it is fine for the agent to know it. Keep it out of committed files:',
          '',
          `  export KEYFLAP_AGENT_TOKEN=${shellQuote(agent.token)}`,
          '',
          '── Claude Code ── (details: docs/integrations/claude-code.md, service mode: docs/integrations/service-mode.md)',
          '',
          '.mcp.json (project root):',
          JSON.stringify(mcp, null, 2),
          '',
          `.claude/settings.json (merge into your settings). The hook reads your copy of the host token in ${paths.hookDir};`,
          'the sandbox and deny rules keep the model from reading it:',
          JSON.stringify(settings, null, 2),
          '',
        ].join('\n'),
      );
      return;
    }
    case 'agent-list': {
      const { agents } = await call<{ agents: AgentListing[] }>(paths.adminSocket, 'agent.list');
      out(formatAgents(agents, cmd.json));
      return;
    }
    case 'agent-mode': {
      const res = await call<{ id: string; intentMode: IntentMode }>(
        paths.adminSocket,
        'agent.mode',
        { id: cmd.id, ...(cmd.mode !== null ? { mode: cmd.mode } : {}) },
      );
      if (cmd.json) {
        out(`${JSON.stringify(res, null, 2)}\n`);
      } else {
        out(
          cmd.mode === null
            ? `Agent ${res.id} intent mode: ${res.intentMode}\n`
            : `Agent ${res.id} intent mode set to ${res.intentMode}.\n`,
        );
      }
      return;
    }
    case 'agent-resume': {
      const res = await call<{
        id: string;
        resumed: boolean;
        wasPaused: boolean;
        hadCooldown: boolean;
      }>(paths.adminSocket, 'agent.resume', { id: cmd.id });
      if (cmd.json) {
        out(`${JSON.stringify(res, null, 2)}\n`);
      } else {
        out(
          res.wasPaused || res.hadCooldown
            ? `Resumed agent ${res.id} (cooldown and pause cleared).\n`
            : `Agent ${res.id} was not paused or in cooldown.\n`,
        );
      }
      return;
    }
    case 'agent-revoke': {
      const { revoked } = await call<{ revoked: boolean }>(paths.adminSocket, 'agent.revoke', {
        id: cmd.id,
      });
      if (!revoked) throw new ServiceCliError(`no active agent with id ${cmd.id}`);
      out(`Revoked agent ${cmd.id}. Its token and browser session stop now.\n`);
      return;
    }
    case 'password-add': {
      const read = secretReader();
      const password = await read('Password: ');
      if (password.length === 0) throw new ServiceCliError('empty password');
      const totp = cmd.totp ? await read('TOTP secret or otpauth:// URI: ') : null;
      const added = await serviceAddPassword(call, paths, {
        site: cmd.site,
        username: cmd.username,
        password,
        ...(totp !== null ? { totp } : {}),
      });
      out(
        `Added a password${totp !== null ? ' + TOTP' : ''} for ${added.domain}` +
          `${cmd.username ? ` (username ${cmd.username})` : ''}, id ${added.id}. Usable now.\n`,
      );
      return;
    }
    case 'password-list': {
      const { passwords } = await call<{ passwords: PasswordRow[] }>(
        paths.adminSocket,
        'password.list',
      );
      out(formatPasswords(passwords, cmd.json));
      return;
    }
    case 'password-import': {
      const owner = passwordExportOwner(sys);
      const text = sys.readUserFile(resolve(sys.cwd, cmd.file), owner, MAX_EXPORT_BYTES);
      if (text === null) throw new ServiceCliError(`can't read ${cmd.file}`);
      const parsed = parseExport(text);
      const { passwords } = await call<{ passwords: PasswordRow[] }>(
        paths.adminSocket,
        'password.list',
      );
      const existing = passwords
        .filter((r) => r.source === 'signer')
        .map((r) => ({ domain: r.registrable_domain, username: r.username }));
      const plan = planImport(parsed, cmd, existing);
      if (plan.preview) {
        out(formatPreview(plan, cmd.file));
        return;
      }
      const r = await runImport(
        plan,
        (l) =>
          serviceAddPassword(adminCall, paths, {
            site: l.url,
            username: l.username,
            password: l.password,
            ...(l.totpText !== null ? { totp: l.totpText } : {}),
          }),
        out,
        cmd.file,
      );
      if (r.stored > 0) out('Usable now.\n');
      if (r.failed > 0) throw new ServiceCliError(`${r.failed} login(s) not stored`);
      return;
    }
    case 'password-remove': {
      const removed = await serviceRemovePassword(call, paths, cmd.id);
      if (!removed) throw new ServiceCliError(`no password with id ${cmd.id}`);
      out(`Removed password ${cmd.id}.\n`);
      return;
    }
    case 'approver-pair': {
      const state = await clearApproverAddress(call, paths);
      if (state.kind === 'latched' || state.kind === 'paused') {
        throw new ServiceCliError(addressRefusalText(state, { sys, m, paths }));
      }
      const r = await call<{ url: string; origin: string; validMinutes: number }>(
        paths.adminSocket,
        'approver.pair',
      );
      out(
        [
          `Open this one-time link on your phone (valid ${r.validMinutes} minutes, single use):`,
          '',
          `  ${r.url}`,
          '',
          'Whoever opens it first becomes an approver (or, if a phone is already paired, asks',
          'that phone to approve). Never paste it into an agent session.',
          '',
        ].join('\n'),
      );
      if (process.stdout.isTTY) {
        const { encodeQr, renderQrTerminal } = await import('@aab/approver');
        out(`${renderQrTerminal(encodeQr(r.url), process.stdout)}\n\n`);
      }
      out(
        'On an iPhone, pair in Safari first, then Share > Add to Home Screen: iOS copies the\n' +
          'pairing into the home-screen app only when you add it.\n',
      );
      return;
    }
    case 'approver-list': {
      const { approvers, native = [] } = await call<{
        approvers: { credentialId: string; origin: string; createdAt: number }[];
        native?: { keyId: string; origin: string; createdAt: number }[];
      }>(paths.signerAdminSocket, 'approver.list');
      const items = [
        ...approvers.map((a) => ({
          id: a.credentialId,
          type: 'passkey',
          origin: a.origin,
          createdAt: a.createdAt,
        })),
        ...native.map((a) => ({
          id: a.keyId,
          type: 'ios-app',
          origin: a.origin,
          createdAt: a.createdAt,
        })),
      ];
      if (cmd.json) {
        out(`${JSON.stringify(items, null, 2)}\n`);
      } else if (items.length === 0) {
        out('No phone approvers. Pair one with: sudo keyflap approver pair\n');
      } else {
        for (const a of items) {
          out(
            `${a.id}  ${a.type.padEnd(7)}  ${a.origin}  ${new Date(a.createdAt).toISOString()}\n`,
          );
        }
      }
      return;
    }
    case 'approver-qr':
      throw new ServiceCliError(
        `in service mode, \`sudo keyflap approver pair\` opens a pairing link and shows its QR code`,
      );
    case 'approver-remove': {
      const { removed } = await call<{ removed: boolean }>(
        paths.signerAdminSocket,
        'approver.remove',
        { credentialId: cmd.id },
      );
      if (!removed) throw new ServiceCliError(`no phone approver with id ${cmd.id}`);
      out(
        `Removed phone approver ${cmd.id}. Its device can no longer approve.` +
          ` With no phone left, \`sudo keyflap approver pair\` offers first-use pairing again.\n`,
      );
      return;
    }
    case 'sessions-list': {
      const { text } = await call<{ text: string }>(paths.adminSocket, 'sessions.list', {
        agent: cmd.agent,
        json: cmd.json,
      });
      out(text);
      return;
    }
    case 'sessions-clear': {
      const r = await call<{ agents: number; site: string | null; cookies: number; pages: number }>(
        paths.adminSocket,
        'sessions.clear',
        {
          ...(cmd.all ? { all: true } : { agent: cmd.agent }),
          ...(cmd.site ? { site: cmd.site } : {}),
        },
      );
      out(
        `Cleared ${r.site ?? 'every site'} for ${r.agents} agent(s): ${r.cookies} cookies, ${r.pages} pages closed.\n`,
      );
      return;
    }
    case 'sessions-keep': {
      const r = await call<{ site: string; added: boolean }>(paths.adminSocket, 'sessions.keep', {
        site: cmd.site,
        ...(cmd.agent ? { agent: cmd.agent } : {}),
      });
      out(
        `${r.added ? 'Keeping' : 'Already keeping'} ${r.site} signed in across restarts for ${cmd.agent ? `agent ${cmd.agent}` : 'every agent'}.\n`,
      );
      return;
    }
    case 'sessions-unkeep': {
      const r = await call<{ site: string; removed: boolean }>(
        paths.adminSocket,
        'sessions.unkeep',
        {
          site: cmd.site,
          ...(cmd.agent ? { agent: cmd.agent } : {}),
        },
      );
      out(
        r.removed
          ? `No longer keeping ${r.site}; it was dropped from the saved state.\n`
          : `${r.site} was not kept.\n`,
      );
      return;
    }
    case 'guard-install': {
      const { serviceGuardInstall } = await import('../guard.ts');
      await serviceGuardInstall({ ...cmd, paths, sys }, out);
      return;
    }
    case 'guard-enable': {
      const { serviceGuardEnable } = await import('../guard.ts');
      await serviceGuardEnable({ ...cmd, paths, m, sys }, out);
      return;
    }
    case 'guard-disable': {
      const { serviceGuardDisable } = await import('../guard.ts');
      await serviceGuardDisable({ paths, m, sys }, out);
      return;
    }
    case 'guard-status': {
      const { serviceGuardStatus } = await import('../guard.ts');
      serviceGuardStatus({ json: cmd.json, paths, sys }, out);
      return;
    }
    case 'help':
    case 'hook-claude-code':
    case 'hook-codex':
    case 'hook-hermes':
    case 'mcp-headers':
    case 'setup':
    case 'doctor':
      return;
    default: {
      const unhandled: never = cmd;
      throw new ServiceCliError(`not available in service mode: ${(unhandled as Command).kind}`);
    }
  }
}
