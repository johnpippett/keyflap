import { describe, expect, it } from 'vitest';
import { codexDenyActive, hermesTerminalBackend } from '../src/doctor-hosts.ts';

describe('doctor-hosts strict config scanners', () => {
  it('fails closed on duplicate or ambiguous Hermes terminal blocks', () => {
    expect(hermesTerminalBackend('terminal:\n  backend: docker\n')).toBe('docker');
    expect(hermesTerminalBackend('terminal:\r\n  # comment\r\n  backend: docker\r\n')).toBe(
      'docker',
    );
    expect(
      hermesTerminalBackend('terminal:\n  backend: docker\nterminal:\n  backend: local\n'),
    ).toBeNull();
    expect(hermesTerminalBackend('terminal:\n  nested:\n    backend: docker\n')).toBeNull();
    expect(hermesTerminalBackend('terminal:\n  backend: docker\n  backend: local\n')).toBeNull();
    expect(hermesTerminalBackend('terminal: { backend: docker }\n')).toBeNull();
  });

  it('checks only the active Codex default_permissions profile and ignores comments', () => {
    const commented =
      'default_permissions = "agent"\n[permissions.agent.filesystem]\n# "~/.keyflap" = "deny"\n';
    expect(codexDenyActive(commented, ['~/.keyflap'])).toBe(false);

    const wrongProfile = [
      'default_permissions = "agent"',
      '[permissions.other.filesystem]',
      '"~/.keyflap" = "deny"',
      '[permissions.agent.filesystem]',
      '"~/.keyflap" = "read"',
    ].join('\n');
    expect(codexDenyActive(wrongProfile, ['~/.keyflap'])).toBe(false);

    const overridden = [
      'default_permissions = "agent"',
      '[permissions.agent.filesystem]',
      '"~/.keyflap" = "deny"',
      '"~/.keyflap" = "allow"',
    ].join('\n');
    expect(codexDenyActive(overridden, ['~/.keyflap'])).toBe(false);

    const valid = [
      'default_permissions = "agent"',
      '[permissions.agent.filesystem]',
      '"~/.keyflap" = "deny"',
    ].join('\n');
    expect(codexDenyActive(valid, ['~/.keyflap'])).toBe(true);
  });
});
