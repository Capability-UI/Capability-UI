---
id: python-sdk
title: Python SDK
sidebar_label: Python SDK
description: Install and use the zero-dependency Python 3.11+ Grantbound Core SDK with full parity and interoperability with TypeScript.
---

# Python SDK

Grantbound Core ships as a **zero-dependency Python 3.11+ package** (`grantbound`, version `0.5.0`) inside the `python/` directory of `Grantbound/grantbound`. It provides full 1:1 parity with `@grantbound/core` across authorization, projection, field redaction, confirmation hashes, approval tokens, attenuated multi-hop delegation, hash-chained receipts, SQLite/PostgreSQL persistence, MCP 2025 JSON-RPC, CLI, and WebMCP.

## Install

Install directly from the `python/` subdirectory on GitHub (PyPI publishing is coming next):

```bash
pip install "git+https://github.com/Grantbound/grantbound.git#subdirectory=python"
```

Requirements:

- Python 3.11 or newer
- Zero third-party runtime dependencies (uses Python stdlib `hashlib`, `hmac`, `secrets`, `sqlite3`, `asyncio`, and `uuid`)
- Ships with `py.typed` (PEP 561) for full static type-checking support

For local development from a clone of `Grantbound/grantbound`:

```bash
pip install -e "./python[dev]"
pytest -v python/tests
```

## Quickstart

```python
import asyncio
from grantbound import (
    Confirmation,
    Resource,
    define_capability,
    deny_by_default,
    redact,
    subject,
)


async def main() -> None:
    gb = deny_by_default(confirmation_key="replace-with-host-secret")
    alice = subject("user:alice", {"role": "owner", "workspace": "acme"})

    # 1. Register a data resource with a sync or async read adapter
    gb.register(
        Resource(
            id="crm.contacts",
            type="data",
            version="1.0",
            sensitivity="confidential",
            schema={"type": "array", "items": {"type": "object"}},
            read=lambda req: [
                {"id": "c1", "name": "Ada Lovelace", "ssn": "123-45-6789"},
            ],
        )
    )

    # 2. Register an executable capability requiring explicit confirmation
    gb.register(
        define_capability(
            id="mail.send",
            operation="execute",
            sensitivity="confidential",
            input_schema={"type": "object", "required": ["to", "body"]},
            output_schema={"type": "object"},
            side_effects=["external_message"],
            risk="high",
            confirmation="explicit",
            idempotency="required",
            reversibility="irreversible",
            handler=lambda inp, ctx: {"sent": True, "to": inp["to"]},
        )
    )

    # 3. Allow read with field redaction, and allow mail.send
    gb.policy.allow(
        id="alice-read-contacts",
        principal={"id": alice.id},
        operation="read",
        resource={"id": "crm.contacts"},
        obligations=[redact(["ssn"])],
        priority=10,
    )
    gb.policy.allow(
        id="alice-send-mail",
        principal={"id": alice.id},
        operation="execute",
        resource={"id": "mail.send"},
        priority=10,
    )

    # 4. Read data (ssn is stripped automatically)
    read_result = await gb.read(subject=alice, resource="crm.contacts", context={})
    print(read_result.items)  # [{'id': 'c1', 'name': 'Ada Lovelace'}]

    # 5. Prepare, confirm, and execute
    payload = {"to": ["team@example.com"], "body": "Quarterly update"}
    prepared = await gb.prepare(
        subject=alice, capability="mail.send", input=payload, context={}
    )
    out = await gb.execute_with_result(
        prepared.request,
        idempotency_key="mail-2026-001",
        confirmation=Confirmation(
            input_hash=prepared.input_hash, confirmed_by=alice.id
        ),
    )
    print(out.receipt.status, out.result)
    print("Chain valid:", gb.verify_receipt_chain().valid)


asyncio.run(main())
```

## Idiomatic Python conventions

- **Pythonic `snake_case` API:** Methods and fields use `snake_case` (`deny_by_default`, `define_capability`, `execute_with_result`, `revoke_grant`, `verify_receipt_chain`, `open_sqlite`, `create_mcp_server`, `run_grantbound_cli`).
- **Sync or `async` callbacks:** Resource `read` functions, capability `handler` functions, `approver_policy`, `sign_receipt`, and MCP `authenticate` hooks can be either regular `def` / `lambda` functions or `async def` coroutines.
- **Typed dataclasses with wire interop:** Core domain objects (`Subject`, `Resource`, `Capability`, `Policy`, `Decision`, `Confirmation`, `DelegationGrant`, `Receipt`) are typed dataclasses exposing `.to_dict()` and `.from_dict()` in the canonical camelCase Grantbound wire format. Public methods also accept plain dicts directly.

## Cross-language interoperability with TypeScript

TypeScript (`@grantbound/core`) and Python (`grantbound`) share the exact same wire format, cryptography, and SQL schema:

- **Canonical JSON & HMAC hashes:** `canonical_input_hash()` and `canonical_confirmation_hash()` produce byte-for-byte identical SHA-256 and HMAC-SHA256 digests to TypeScript's `canonicalInputHash()` and `canonicalConfirmationHash()`.
- **Approval tokens:** An approval token issued by `issueApprovalToken()` in Node.js verifies cleanly in Python's `verify_approval_token()`, and vice versa, when both services share the same `confirmation_key` and policy revision.
- **Shared SQLite and PostgreSQL databases:** A SQLite database written by Node.js (`openNodeSqlite` + `SqliteGrantboundPersistence`) can be opened and hydrated by Python (`open_sqlite` + `SqliteGrantboundPersistence`), including declarative policies, delegations, prepared actions, and mixed TypeScript + Python SHA-256 receipt hash chains.

```python
from grantbound import (
    GRANTBOUND_SQLITE_SCHEMA,
    SqliteGrantboundPersistence,
    deny_by_default,
    open_sqlite,
)

handle = open_sqlite("./grantbound.db")
handle.exec(GRANTBOUND_SQLITE_SCHEMA)
persistence = SqliteGrantboundPersistence(handle.client)

gb = deny_by_default(persistence=persistence, confirmation_key="shared-host-secret")
await gb.hydrate()
```

## CLI in Python

Installing `grantbound` registers the `grantbound` command-line client. Point `--host` at either a Python file path or a dotted module path that exports `grantbound`:

```bash
grantbound --host ./setup.py --subject user:alice tools list
grantbound --host my_app.grantbound_host --subject user:alice resources read grantbound://crm.contacts
```

## Module map

| TypeScript (`src/`) | Python (`grantbound`) | Responsibility |
|---|---|---|
| `src/runtime.ts` | `grantbound.runtime` | `Grantbound`, `PolicyStore`, receipts, hash chaining, delegation, conditions, MCP 2025 server |
| `src/persistence.ts` | `grantbound.persistence` | `open_sqlite`, `SqliteGrantboundPersistence`, `PostgresPersistence`, SQL schemas and migration |
| `src/protocol.ts` | `grantbound.protocol` | `MemoryActionTokenService`, `capability_to_tool`, `build_execution_request` |
| `src/adapters.ts` | `grantbound.adapters` | `ExternalAgentResource`, `AgentRuntimeAdapter`, `MemoryResourceRegistry` |
| `src/components.ts` | `grantbound.components` | `CapabilityRegistry`, `PolicyEngine`, `Projector`, `Executor`, `create_components` |
| `src/mcp-client.ts` | `grantbound.mcp_client` | `MCPClient`, `connect_mcp`, `mount_mcp`, `mount_mcp_async` |
| `src/cli.ts` | `grantbound.cli` | `run_grantbound_cli`, `create_grantbound_cli`, `load_grantbound_cli_host` |
| `src/webmcp.ts` | `grantbound.webmcp` | `project_to_web_mcp_tools`, `bind_web_mcp_context`, `AbortController` |
