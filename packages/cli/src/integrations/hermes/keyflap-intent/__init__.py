"""Keyflap intent plugin for Hermes Agent (docs/integrations/hermes.md in the Keyflap repo).

On every admitted gateway message (``post_gateway_admission``) it runs
``keyflap hook hermes ...`` with the hook's arguments as JSON on stdin. That command decides
everything (owner allowlist, direct messages only, no synthetic turns) and records the
text verbatim as the Keyflap agent's live intent. This file only forwards: it never reads
the text, logs nothing about the message, never changes or consumes it, and always
returns None, so Hermes handles the message exactly as without the plugin.

Settings come from ``config.json`` next to this file (no secrets in it):
  {"command": ["/usr/bin/node", "/path/to/keyflap/packages/cli/src/main.ts"],
   "agent": "<agent id>", "owners": ["telegram:123456789"],
   "profile": null, "dataDir": null, "service": false}
Python standard library only.
"""

import asyncio
import json
import logging
import os

_DIR = os.path.dirname(os.path.abspath(__file__))
_TIMEOUT_SECONDS = 5.0
logger = logging.getLogger(__name__)


def build_argv(cfg):
    """The ``keyflap hook hermes`` argv from config.json; raises ValueError if it is unusable."""
    command, agent, owners = cfg.get("command"), cfg.get("agent"), cfg.get("owners")
    strings = lambda v: isinstance(v, list) and v and all(isinstance(x, str) and x for x in v)
    if not strings(command) or not os.path.isabs(command[0]):
        raise ValueError("command must be a list starting with an absolute path")
    if not isinstance(agent, str) or not agent or not strings(owners):
        raise ValueError("agent and owners are required")
    argv = [*command, "hook", "hermes", "--agent", agent]
    for owner in owners:
        argv += ["--owner", owner]
    if cfg.get("profile"):
        argv += ["--profile", str(cfg["profile"])]
    if cfg.get("service") is True:
        argv.append("--service")
    elif cfg.get("dataDir"):
        argv += ["--data-dir", str(cfg["dataDir"])]
    return argv


_MAX_INPUT_BYTES = 1024 * 1024
_MAX_CONCURRENCY = 4


def _should_forward(kwargs, owners, profile):
    if owners is None:
        return True
    platform = kwargs.get("platform")
    source = kwargs.get("source")
    message_id = kwargs.get("message_id")
    if not isinstance(platform, str) or not platform:
        return False
    if not isinstance(message_id, str) or not message_id:
        return False
    if not isinstance(source, dict):
        return False
    if source.get("platform") != platform:
        return False
    if source.get("chat_type") != "dm":
        return False
    if source.get("is_bot") not in (None, False):
        return False
    if profile and kwargs.get("profile") not in (None, profile):
        return False
    user_id = source.get("user_id")
    if not isinstance(user_id, str) and not isinstance(user_id, int):
        return False
    return f"{platform}:{user_id}" in owners


def make_callback(
    argv,
    timeout=_TIMEOUT_SECONDS,
    *,
    owners=None,
    profile=None,
    max_concurrency=_MAX_CONCURRENCY,
):
    owner_set = set(owners) if owners is not None else None
    sems = {}

    async def on_admission(**kwargs):
        if not _should_forward(kwargs, owner_set, profile):
            return None
        payload = {"event": "post_gateway_admission", **{k: kwargs.get(k) for k in (
            "platform", "session_key", "message_id", "text", "source")}}
        try:
            data = json.dumps(payload, default=str).encode("utf-8")
        except Exception:
            return None
        if len(data) > _MAX_INPUT_BYTES:
            return None
        loop = asyncio.get_running_loop()
        sem = sems.get(loop)
        if sem is None:
            sem = asyncio.Semaphore(max(1, max_concurrency))
            sems[loop] = sem
        if sem.locked():
            return None
        async with sem:
            proc = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv, stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
                await asyncio.wait_for(proc.communicate(data), timeout)
            except asyncio.CancelledError:
                _kill(proc)
                raise  # the gateway is cancelling this turn; Hermes treats it as "not handled"
            except Exception:
                _kill(proc)  # timeout, missing command, ...: no intent (the login is denied)
                try:
                    if proc is not None:
                        await asyncio.wait_for(proc.wait(), 1.0)
                except Exception:
                    pass
        return None
    return on_admission


def _kill(proc):
    try:
        if proc is not None and proc.returncode is None:
            proc.kill()
    except Exception:
        pass


def register(ctx):
    try:
        with open(os.path.join(_DIR, "config.json"), encoding="utf-8") as f:
            cfg = json.load(f)
        argv = build_argv(cfg)
    except Exception:
        logger.warning("keyflap-intent: config.json missing or invalid; no Keyflap intents are recorded")
        return
    owners = cfg.get("owners")
    profile = cfg.get("profile")
    ctx.register_hook(
        "post_gateway_admission",
        make_callback(argv, owners=owners, profile=profile),
    )
