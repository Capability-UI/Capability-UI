# `grantbound` (Python Core SDK)

Zero-dependency Python 3.11+ port of `@grantbound/core` (`0.5.0`) with full API, security, cryptographic, MCP JSON-RPC, and SQLite/PostgreSQL persistence parity.

## Features

- **Zero runtime dependencies**: Uses only the Python standard library (`hashlib`, `hmac`, `secrets`, `sqlite3`, `asyncio`, `uuid`).
- **Deny-by-default authorization**: `deny_by_default()`, `PolicyStore` (`allow`, `deny`, `guardrail`, `load_snapshot`), priority-50 escalation guardrails, declarative & callable conditions, time windows, sensitivity ceilings.
- **Authorized projection & redaction**: `discover()`, `project()`, structural field redaction (`redact()`), subject-bound single-use action tokens.
- **Cryptographically bound confirmations**: `prepare()` / `execute()` / `execute_with_result()`, HMAC-SHA256 input & binding hashes, single-use replay prevention, `issue_approval_token()` / `verify_approval_token()`, customizable `approver_policy`.
- **Attenuated multi-hop delegation**: `delegate()`, `revoke_grant()` with cascade revocation, exact NFA glob-inclusion checks (`is_pattern_subset_of`), obligation inheritance.
- **Tamper-evident hash-chained receipts & reversal**: `MemoryReceiptSink`, `PersistentReceiptSink`, `verify_receipt_chain()`, `reverse()`, `scrub_for_resource()`.
- **MCP Server, MCP Client & WebMCP Bridge**: `create_mcp_server()`, `MCPClient`, `mount_mcp_async()`, `bind_web_mcp_context()`, and the `grantbound` CLI (`run_grantbound_cli()`).
- **Wire & DB interoperability with `@grantbound/core` (TypeScript)**: Identical canonical JSON hashing, HMAC approval tokens, SHA-256 receipt chains, and SQLite/PostgreSQL schemas.

## Installation

Install directly from the `python/` subdirectory on GitHub (PyPI publishing is coming next):

```bash
pip install "git+https://github.com/Grantbound/grantbound.git#subdirectory=python"
```

For local development and running tests from a clone of `Grantbound/grantbound`:

```bash
pip install -e "./python[dev]"
pytest -v python/tests
```

## Quick Start

```python
import asyncio
from grantbound import (
    Confirmation,
    define_capability,
    deny_by_default,
    subject,
)

async def main() -> None:
    gb = deny_by_default(confirmation_key="replace-with-host-secret")
    alice = subject("user:alice", {"role": "owner"})

    gb.register(
        define_capability(
            id="mail.send",
            operation="execute",
            sensitivity="confidential",
            risk="high",
            confirmation="explicit",
            idempotency="required",
            reversibility="irreversible",
            handler=lambda inp, ctx: {"sent": True, "to": inp["to"]},
        )
    )
    gb.policy.allow(
        id="alice-mail",
        principal={"id": alice.id},
        operation="execute",
        resource={"id": "mail.send"},
        priority=10,
    )

    payload = {"to": ["team@example.com"], "body": "Quarterly update"}
    prepared = await gb.prepare(subject=alice, capability="mail.send", input=payload, context={})

    result = await gb.execute_with_result(
        prepared.request,
        idempotency_key="mail-1",
        confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=alice.id),
    )
    print(result.receipt.status, result.result)

asyncio.run(main())
```
