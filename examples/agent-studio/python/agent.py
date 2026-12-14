#!/usr/bin/env python3
"""PydanticAI agent that calls Grantbound through JSON-RPC MCP."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import socket
import sys
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from uuid import uuid4

SYSTEM_PROMPT = """You are the Keel floor copilot. Harbor is a warehouse.

When they ask for a dashboard or KPIs, emit only stat surfaces. When they ask for a briefing, count sheet, worklist, or submit desk, invent a layout from the authorized view (custom titles, column subsets, cards vs tables). Do not only reuse the green shortcut chips.

You may only change data by calling Grantbound MCP tools. The canvas is not a security boundary.
After tools run, summarize the receipt status. If a tool is denied, explain the reason code
and do not pretend the write succeeded.

When they ask to see, add, or build UI, emit a fenced grantbound-ui JSON block after a short reply:

```grantbound-ui
{"op":"upsert","surfaces":[{"id":"table:products-low","title":"Below reorder","kind":"table","resourceId":"inventory.products","filter":"belowReorder"}]}
```

ops:
- upsert: add or replace surfaces by id
- replace: rebuild the canvas
- clear: empty the canvas

kind must be table, form, stat, cards, or notice.
Use only resource ids and capability ids from the authorized view in this turn.
Do not include a submit form unless inventory.submitPurchaseOrder is listed.
Do not include unitCost in columns unless that field is present for this shift.

Prefer inventory.draftPurchaseOrder for restock. Include a short reason string.
Use inventory.submitPurchaseOrder only when they clearly ask to send the order.
Use inventory.adjust for count corrections.
"""

CUP_UI_RE = re.compile(r"```grantbound-ui\s*([\s\S]*?)```", re.IGNORECASE)


@dataclass
class CupClient:
    url: str
    subject_id: str

    def _payload(self, method: str, params: dict[str, Any], request_id: int = 1) -> dict[str, Any]:
        merged = {
            "subjectId": self.subject_id,
            "context": {"purpose": "agent_studio", "channel": "agent"},
            **params,
        }
        return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": merged}

    async def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        payload = json.dumps(self._payload(method, params or {})).encode("utf-8")
        request = Request(self.url, data=payload, headers={"content-type": "application/json"}, method="POST")
        with urlopen(request, timeout=30) as response:
            body = json.loads(response.read().decode("utf-8"))
        if body.get("error"):
            raise RuntimeError(body["error"].get("message", "MCP error"))
        return body.get("result")


def upsert_surfaces(current: list[Any], incoming: list[Any]) -> list[Any]:
    by_id: dict[str, Any] = {}
    for item in current:
        if isinstance(item, dict) and item.get("id"):
            by_id[str(item["id"])] = item
    for item in incoming:
        if isinstance(item, dict) and item.get("id"):
            by_id[str(item["id"])] = item
    return list(by_id.values())


def apply_cup_ui(text: str, surfaces: list[Any]) -> tuple[str, list[Any]]:
    match = CUP_UI_RE.search(text)
    if not match:
        return text.strip(), surfaces
    try:
        payload = json.loads(match.group(1))
    except json.JSONDecodeError:
        return CUP_UI_RE.sub("", text).strip(), surfaces
    op = payload.get("op") if isinstance(payload, dict) else "upsert"
    incoming = payload.get("surfaces") if isinstance(payload, dict) else []
    if not isinstance(incoming, list):
        incoming = []
    if op == "clear":
        next_surfaces: list[Any] = []
    elif op == "replace":
        next_surfaces = incoming
    else:
        next_surfaces = upsert_surfaces(surfaces, incoming)
    return CUP_UI_RE.sub("", text).strip(), next_surfaces


def build_agent(model_name: str, api_key: str, base_url: str | None):
    from pydantic_ai import Agent, RunContext
    try:
        from pydantic_ai.models.openai import OpenAIChatModel
    except ImportError:  # pydantic-ai < 1.0
        from pydantic_ai.models.openai import OpenAIModel as OpenAIChatModel
    from pydantic_ai.providers.openai import OpenAIProvider

    provider_kwargs: dict[str, Any] = {"api_key": api_key}
    if base_url:
        provider_kwargs["base_url"] = base_url
    model = OpenAIChatModel(model_name, provider=OpenAIProvider(**provider_kwargs))
    agent = Agent(model, system_prompt=SYSTEM_PROMPT, deps_type=CupClient)

    @agent.tool
    async def cup_list_resources(ctx: RunContext[CupClient]) -> str:
        """List Grantbound resources this principal may discover."""
        result = await ctx.deps.call("resources/list")
        return json.dumps(result, indent=2)

    @agent.tool
    async def cup_read_resource(ctx: RunContext[CupClient], uri: str) -> str:
        """Read a Grantbound resource. uri looks like grantbound://inventory.products."""
        if not uri.startswith("grantbound://"):
            uri = f"grantbound://{uri}"
        result = await ctx.deps.call("resources/read", {"uri": uri})
        return json.dumps(result, indent=2)

    @agent.tool
    async def cup_list_tools(ctx: RunContext[CupClient]) -> str:
        """List Grantbound capabilities the principal may execute."""
        result = await ctx.deps.call("tools/list", {"goal": "manage inventory"})
        return json.dumps(result, indent=2)

    @agent.tool
    async def cup_call_tool(ctx: RunContext[CupClient], name: str, arguments_json: str) -> str:
        """Execute a Grantbound capability. arguments_json is a JSON object. Confirmation is bound automatically."""
        try:
            arguments = json.loads(arguments_json or "{}")
        except json.JSONDecodeError as exc:
            return json.dumps({"isError": True, "error": f"Invalid arguments JSON: {exc}"})
        if not isinstance(arguments, dict):
            return json.dumps({"isError": True, "error": "Tool arguments must be a JSON object"})
        result = await ctx.deps.call(
            "tools/call",
            {
                "name": name,
                "arguments": arguments,
                "confirmation": {"confirmedBy": ctx.deps.subject_id},
                "idempotencyKey": f"agent-{name}-{uuid4()}",
            },
        )
        return json.dumps(result, indent=2)

    return agent


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def validate_remote_base_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme != "https":
        raise ValueError("Custom OpenAI baseUrl must use https://")
    if parsed.username or parsed.password:
        raise ValueError("Custom OpenAI baseUrl must not contain credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Custom OpenAI baseUrl is missing a hostname")
    if host in ("localhost", "metadata.google.internal", "metadata") or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("Custom OpenAI baseUrl host is not allowed")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if _is_forbidden_ip(ip_obj):
            raise ValueError("Custom OpenAI baseUrl cannot target private or loopback IP addresses")
        return raw_url
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Custom OpenAI baseUrl host could not be resolved: {exc}") from exc
    if not infos:
        raise ValueError("Custom OpenAI baseUrl host did not resolve")
    for info in infos:
        addr = info[4][0]
        resolved_ip = ipaddress.ip_address(addr)
        if _is_forbidden_ip(resolved_ip):
            raise ValueError("Custom OpenAI baseUrl resolved to a private or loopback IP address")
    return raw_url


def view_brief(view: Any) -> str:
    if not isinstance(view, dict):
        return "{}"
    resources = view.get("resources") or []
    capabilities = view.get("capabilities") or []
    resource_ids = []
    for item in resources:
        if isinstance(item, dict):
            ref = item.get("ref") or {}
            resource_ids.append({
                "id": ref.get("id"),
                "visibility": item.get("visibility"),
                "hiddenFields": [field.get("path") for field in (item.get("fields") or []) if isinstance(field, dict) and field.get("readable") is False],
            })
    cap_ids = [item.get("id") for item in capabilities if isinstance(item, dict)]
    return json.dumps({"resources": resource_ids, "capabilities": cap_ids})


async def handle(request: dict[str, Any]) -> dict[str, Any]:
    openai = request.get("openai") if isinstance(request.get("openai"), dict) else {}
    caller_key = str(openai.get("apiKey") or "").strip()
    caller_base = str(openai.get("baseUrl") or "").strip()
    env_base = (os.environ.get("OPENAI_BASE_URL") or "").strip()
    has_custom_base = bool(caller_base) and caller_base != env_base

    if has_custom_base:
        try:
            base_url = validate_remote_base_url(caller_base)
        except ValueError as exc:
            return {"text": f"Rejected OpenAI baseUrl: {exc}", "surfaces": request.get("surfaces") if isinstance(request.get("surfaces"), list) else []}
        if not caller_key:
            return {"text": "Custom baseUrl requires a caller-supplied API key; server OPENAI_API_KEY will not be sent to custom endpoints.", "surfaces": request.get("surfaces") if isinstance(request.get("surfaces"), list) else []}
        api_key = caller_key
    else:
        base_url = env_base
        api_key = caller_key or (os.environ.get("OPENAI_API_KEY") or "").strip()

    model_name = str(openai.get("model") or os.environ.get("OPENAI_MODEL") or "gpt-4.1-mini")
    subject_id = str(request.get("subjectId") or "user:nia")
    message = str(request.get("message") or "")
    surfaces = request.get("surfaces") if isinstance(request.get("surfaces"), list) else []
    mcp_url = os.environ.get("CUP_MCP_URL") or "http://127.0.0.1:8784/mcp"
    grantbound = CupClient(url=mcp_url, subject_id=subject_id)

    if not api_key:
        listing = await grantbound.call("tools/list", {"goal": "manage inventory"})
        tools = listing.get("tools") if isinstance(listing, dict) else listing
        names = [item.get("name") for item in tools] if isinstance(tools, list) else []
        return {
            "text": (
                "No OpenAI API key configured. The canvas still generates tables and forms "
                f"from this shift. Set OPENAI_API_KEY to change data in chat. Usable tools: {names}"
            ),
            "surfaces": surfaces,
        }

    prompt = (
        f"{message}\n\n"
        f"Authorized view: {view_brief(request.get('view'))}\n"
        f"Current canvas: {json.dumps(surfaces)}\n"
        "If they want to see data, add UI. If they want a count or PO change, call Grantbound tools."
    )

    try:
        agent = build_agent(model_name, api_key, base_url or None)
        result = await agent.run(prompt, deps=grantbound)
        text = getattr(result, "output", None) or getattr(result, "data", None) or str(result)
        cleaned, next_surfaces = apply_cup_ui(str(text), surfaces)
        return {"text": cleaned, "surfaces": next_surfaces}
    except Exception as exc:  # noqa: BLE001
        return {"text": f"Agent error: {exc}", "surfaces": surfaces}


async def main() -> None:
    loop = asyncio.get_event_loop()
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin)
    while True:
        line = await reader.readline()
        if not line:
            break
        raw = line.decode("utf-8", errors="replace").strip()
        if not raw:
            continue
        try:
            request = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"id": None, "error": f"Invalid JSON: {exc}"}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(request, dict):
            sys.stdout.write(json.dumps({"id": None, "error": "Request must be a JSON object"}) + "\n")
            sys.stdout.flush()
            continue
        result = await handle(request)
        sys.stdout.write(json.dumps({"id": request.get("id"), "result": result}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    asyncio.run(main())
