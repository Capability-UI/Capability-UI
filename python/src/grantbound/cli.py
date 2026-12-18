"""Grantbound CLI: MCP-shaped command-line client executing JSON-RPC methods against Grantbound."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
import importlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any, Union

from .runtime import (
    Confirmation,
    Grantbound,
    MCPPrompt,
    MCPServer,
    Subject,
    create_mcp_server,
    subject,
)

USAGE = """Usage: grantbound-core [flags] <command>

Grantbound Core CLI is an MCP-shaped client. Every command becomes one JSON-RPC method
against the same Grantbound server profile used by agents.

Commands:
  init                         initialize
  resources list               resources/list
  resources prepare <uri>      resources/prepare
  resources read <uri>         resources/read
  resources templates          resources/templates/list
  tools list                   tools/list
  tools prepare <name>         tools/prepare
  tools call <name>            tools/call
  prompts list                 prompts/list
  prompts get <name>           prompts/get

Flags:
  --host <module>              Python module or file exporting grantbound
  --subject <id>               principal for this call
  --approver <id>              human approver principal for --confirm
  --purpose <text>             request purpose
  --scope <json>               request scope object
  --context <json>             extra request context
  --goal <text>                goal for tools list
  --args <json>                tool or prompt arguments
  --request-id <id>            prepared requestId for tools call / resources read
  --action-token <token>       actionToken from tools list / project()
  --confirm                    bind confirmation to the current subject and args
  --idempotency-key <key>      required when the capability says so
  --delegation <json>          DelegationGrant JSON for an attenuated call
  --help                       print this message
"""


@dataclass
class GrantboundCliHost:
    grantbound: Grantbound
    name: str | None = None
    authenticate: Callable[[dict[str, Any]], Union[Subject, Awaitable[Subject]]] | None = None
    prompts: list[MCPPrompt] | None = None


@dataclass
class GrantboundCliResult:
    exit_code: int
    response: dict[str, Any] | None = None


@dataclass
class _ParsedCli:
    help: bool = False
    host: str | None = None
    subject_id: str | None = None
    approver_id: str | None = None
    purpose: str | None = None
    scope: dict[str, Any] | None = None
    context: dict[str, Any] = field(default_factory=dict)
    goal: str | None = None
    args: dict[str, Any] = field(default_factory=dict)
    request_id: str | None = None
    action_token: str | None = None
    confirm: bool = False
    idempotency_key: str | None = None
    delegation: Any = None
    command: list[str] = field(default_factory=list)


def _parse_json_object(raw: str, flag: str) -> dict[str, Any]:
    val = json.loads(raw)
    if not isinstance(val, dict):
        raise ValueError(f"{flag} must be a JSON object")
    return val


def _parse_argv(argv: Sequence[str]) -> _ParsedCli:
    parsed = _ParsedCli()
    i = 0
    n = len(argv)
    while i < n:
        token = argv[i]
        i += 1
        if not token:
            continue
        if token in ("--help", "-h"):
            parsed.help = True
            continue
        if token == "--confirm":
            parsed.confirm = True
            continue
        if token.startswith("--"):
            key = token[2:]
            if i >= n:
                raise ValueError(f"Missing value for --{key}")
            value = argv[i]
            i += 1
            if key == "host":
                parsed.host = value
            elif key == "subject":
                parsed.subject_id = value
            elif key == "approver":
                parsed.approver_id = value
            elif key == "purpose":
                parsed.purpose = value
            elif key == "goal":
                parsed.goal = value
            elif key == "request-id":
                parsed.request_id = value
            elif key == "action-token":
                parsed.action_token = value
            elif key == "idempotency-key":
                parsed.idempotency_key = value
            elif key == "scope":
                parsed.scope = _parse_json_object(value, "--scope")
            elif key == "context":
                parsed.context = _parse_json_object(value, "--context")
            elif key == "args":
                parsed.args = _parse_json_object(value, "--args")
            elif key == "delegation":
                parsed.delegation = json.loads(value)
            else:
                raise ValueError(f"Unknown flag --{key}")
            continue
        parsed.command.append(token)
    return parsed


def _to_method(command: Sequence[str]) -> tuple[str, dict[str, Any]]:
    head = command[0] if len(command) > 0 else None
    sub = command[1] if len(command) > 1 else None
    rest = list(command[2:])
    if head in ("init", "initialize"):
        return "initialize", {}
    if head == "resources" and sub == "list":
        return "resources/list", {}
    if head == "resources" and sub == "prepare":
        return "resources/prepare", {"uri": rest[0] if rest else None}
    if head == "resources" and sub == "read":
        return "resources/read", {"uri": rest[0] if rest else None}
    if head == "resources" and sub == "templates":
        return "resources/templates/list", {}
    if head == "tools" and sub == "list":
        return "tools/list", {}
    if head == "tools" and sub == "prepare":
        return "tools/prepare", {"name": rest[0] if rest else None}
    if head == "tools" and sub == "call":
        return "tools/call", {"name": rest[0] if rest else None}
    if head == "prompts" and sub == "list":
        return "prompts/list", {}
    if head == "prompts" and sub == "get":
        return "prompts/get", {"name": rest[0] if rest else None}
    raise ValueError(f"Unknown command: {' '.join(command) or '(empty)'}")


async def load_grantbound_cli_host(module_path: str) -> GrantboundCliHost:
    path = Path(module_path)
    if path.exists() and path.is_file():
        spec = importlib.util.spec_from_file_location("grantbound_cli_host", path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load host module from {module_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    else:
        mod = importlib.import_module(module_path)

    host_obj = getattr(mod, "host", mod)
    gb = getattr(host_obj, "grantbound", None) if not isinstance(host_obj, dict) else host_obj.get("grantbound")
    if gb is None:
        raise ValueError("Host module must export grantbound")
    if isinstance(host_obj, GrantboundCliHost):
        return host_obj
    if isinstance(host_obj, dict):
        return GrantboundCliHost(
            grantbound=gb,
            name=host_obj.get("name"),
            authenticate=host_obj.get("authenticate"),
            prompts=host_obj.get("prompts"),
        )
    return GrantboundCliHost(
        grantbound=gb,
        name=getattr(host_obj, "name", None),
        authenticate=getattr(host_obj, "authenticate", None),
        prompts=getattr(host_obj, "prompts", None),
    )


class GrantboundCli:
    def __init__(self, host: GrantboundCliHost) -> None:
        self._host = host
        self._cached_server: MCPServer | None = None

    @property
    def server(self) -> MCPServer:
        if self._cached_server is None:
            self._cached_server = create_mcp_server(
                grantbound=self._host.grantbound,
                name=self._host.name or "grantbound-cli",
                authenticate=self._host.authenticate,
                prompts=self._host.prompts,
            )
        return self._cached_server

    async def run(self, argv: Sequence[str], write: Callable[[str], None] | None = None) -> GrantboundCliResult:
        return await run_grantbound_cli(
            argv=argv,
            grantbound=self._host.grantbound,
            name=self._host.name,
            authenticate=self._host.authenticate,
            prompts=self._host.prompts,
            write=write,
        )


def create_grantbound_cli(host: GrantboundCliHost) -> GrantboundCli:
    return GrantboundCli(host)


async def run_grantbound_cli(
    *,
    argv: Sequence[str],
    grantbound: Grantbound | None = None,
    name: str | None = None,
    authenticate: Callable[[dict[str, Any]], Union[Subject, Awaitable[Subject]]] | None = None,
    prompts: Sequence[MCPPrompt] | None = None,
    write: Callable[[str], None] | None = None,
) -> GrantboundCliResult:
    writer = write or (lambda text: sys.stdout.write(text))
    try:
        parsed = _parse_argv(argv)
        if parsed.help:
            writer(USAGE)
            return GrantboundCliResult(exit_code=0)
        if not parsed.command:
            writer(USAGE)
            return GrantboundCliResult(exit_code=2)

        host: GrantboundCliHost | None = None
        if grantbound is not None:
            host = GrantboundCliHost(
                grantbound=grantbound,
                name=name,
                authenticate=authenticate,
                prompts=list(prompts) if prompts is not None else None,
            )
        elif parsed.host is not None:
            host = await load_grantbound_cli_host(parsed.host)
        if host is None or host.grantbound is None:
            raise ValueError("Provide --host <module> or pass grantbound to run_grantbound_cli")

        method, extra = _to_method(parsed.command)
        if (
            method in ("resources/read", "resources/prepare", "tools/call", "tools/prepare", "prompts/get")
            and not extra.get("name")
            and not extra.get("uri")
        ):
            raise ValueError(f"{method} requires a name or uri argument")

        purpose = (
            parsed.purpose
            if isinstance(parsed.purpose, str)
            else parsed.context.get("purpose")
            if isinstance(parsed.context.get("purpose"), str)
            else None
        )
        context: dict[str, Any] = {
            **parsed.context,
            "channel": parsed.context.get("channel") or "cli",
        }
        if purpose is not None:
            context["purpose"] = purpose

        cap_name = extra.get("name") if isinstance(extra.get("name"), str) else None
        confirmed_by = parsed.approver_id or parsed.subject_id
        approver_subject = subject(parsed.approver_id, {}, True) if parsed.approver_id else None
        confirmation_obj: Confirmation | None = None
        if parsed.confirm and parsed.subject_id and confirmed_by and cap_name:
            confirmation_obj = Confirmation(
                input_hash=host.grantbound.confirmation_hash(
                    cap_name,
                    parsed.args,
                    subject_id=parsed.subject_id,
                    scope=parsed.scope,
                    purpose=purpose,
                    request_id=parsed.request_id,
                ),
                confirmed_by=confirmed_by,
                approver_subject=approver_subject,
            )

        request: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": {
                "subjectId": parsed.subject_id,
                "scope": parsed.scope,
                "context": context,
                "goal": parsed.goal,
                "arguments": parsed.args,
                "requestId": parsed.request_id,
                "actionToken": parsed.action_token,
                "confirmation": confirmation_obj.to_dict() if confirmation_obj is not None else None,
                "idempotencyKey": parsed.idempotency_key,
                "delegation": parsed.delegation,
                **extra,
            },
        }

        def _default_auth(incoming: dict[str, Any]) -> Subject:
            raw_id = (incoming.get("params") or {}).get("subjectId")
            if not isinstance(raw_id, str) or not raw_id.strip():
                return subject("anonymous", {}, False)
            return subject(raw_id.strip(), {}, True)

        server = create_mcp_server(
            grantbound=host.grantbound,
            name=host.name or name or "grantbound-cli",
            authenticate=host.authenticate or authenticate or _default_auth,
            resolve_context=lambda _req, _sub, _ctx: context,
            resolve_scope=lambda _req, _sub, _sc: parsed.scope,
            resolve_confirmation=lambda _req, _sub, wire_conf: confirmation_obj if confirmation_obj is not None else wire_conf,
            prompts=host.prompts or prompts,
        )
        response = await server.handle(request)
        writer(f"{json.dumps(response, indent=2)}\n")
        if response.get("error"):
            return GrantboundCliResult(exit_code=1, response=response)
        res_obj = response.get("result")
        is_err = isinstance(res_obj, dict) and bool(res_obj.get("isError"))
        return GrantboundCliResult(exit_code=1 if is_err else 0, response=response)
    except Exception as exc:
        writer(f"{str(exc) or 'CLI failed'}\n{USAGE}")
        return GrantboundCliResult(exit_code=2)


def main(argv: Sequence[str] | None = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    result = asyncio.run(run_grantbound_cli(argv=args))
    raise SystemExit(result.exit_code)
