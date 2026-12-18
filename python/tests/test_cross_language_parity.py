"""Cross-language parity tests proving byte-for-byte cryptographic & SQLite interoperability with TypeScript @grantbound/core."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import pytest

from grantbound import (
    UNDEFINED,
    BigIntValue,
    Confirmation,
    SqliteGrantboundPersistence,
    canonical_confirmation_hash,
    canonical_input_hash,
    define_capability,
    deny_by_default,
    open_sqlite,
    subject,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TS_DIST_ENTRY = REPO_ROOT / "dist" / "src" / "index.js"


def _run_node(script: str) -> dict:
    if not shutil.which("node") or not TS_DIST_ENTRY.exists():
        pytest.skip("Built TypeScript @grantbound/core (dist/src/index.js) and node are required for cross-language tests")
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(f"Node script failed ({proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return json.loads(proc.stdout.strip())


def test_cross_language_canonical_hashes_match_typescript():
    ts_result = _run_node(
        """
        import { canonicalInputHash, canonicalConfirmationHash } from './dist/src/index.js';
        const nested = { z: [1, 2.5, true, null, { b: 'hi', a: '🌍' }], a: 1 };
        const key = 'shared-hmac-secret-key';
        const out = {
          nestedPlain: canonicalInputHash(nested),
          nestedKeyed: canonicalInputHash(nested, key),
          dateHash: canonicalInputHash(new Date('2026-06-01T12:34:56.789Z')),
          bytesHash: canonicalInputHash(new Uint8Array([0, 1, 2, 255])),
          undefHash: canonicalInputHash(undefined),
          bigintHash: canonicalInputHash(42n),
          forgedTagHash: canonicalInputHash({ __gb_tag__: 'Undefined' }),
          confHash: canonicalConfirmationHash({
            capability: 'funds.transfer',
            operation: 'execute',
            input: { amount: 100, to: 'acct-1' },
            policyVersion: 'policy-3',
            subjectId: 'user:alice',
            scope: { workspace: 'ws-a' },
            purpose: 'invoice',
          }, key),
        };
        console.log(JSON.stringify(out));
        """
    )

    nested_reordered = {"a": 1.0, "z": [1, 2.5, True, None, {"a": "🌍", "b": "hi"}]}
    key = "shared-hmac-secret-key"

    assert canonical_input_hash(nested_reordered) == ts_result["nestedPlain"]
    assert canonical_input_hash(nested_reordered, key) == ts_result["nestedKeyed"]
    assert canonical_input_hash(datetime(2026, 6, 1, 12, 34, 56, 789_000, tzinfo=timezone.utc)) == ts_result["dateHash"]
    assert canonical_input_hash(bytes([0, 1, 2, 255])) == ts_result["bytesHash"]
    assert canonical_input_hash(UNDEFINED) == ts_result["undefHash"]
    assert canonical_input_hash(BigIntValue(42)) == ts_result["bigintHash"]
    assert canonical_input_hash({"__gb_tag__": "Undefined"}) == ts_result["forgedTagHash"]
    assert (
        canonical_confirmation_hash(
            {
                "capability": "funds.transfer",
                "operation": "execute",
                "input": {"to": "acct-1", "amount": 100.0},
                "policyVersion": "policy-3",
                "subjectId": "user:alice",
                "scope": {"workspace": "ws-a"},
                "purpose": "invoice",
            },
            key,
        )
        == ts_result["confHash"]
    )


def test_cross_language_approval_tokens_interoperate_both_directions():
    fixed_dt = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    gb_py = deny_by_default(confirmation_key="shared-token-key", clock=lambda: fixed_dt)
    gb_py.policy.set_revision(2)

    py_token = gb_py.issue_approval_token(
        input_hash="deadbeef",
        subject_id="agent:coder",
        approver_id="user:alice",
        expires_in_ms=60_000,
    )

    ts_out = _run_node(
        f"""
        import {{ denyByDefault }} from './dist/src/index.js';
        const fixed = new Date('2026-06-01T12:00:00.000Z');
        const gb = denyByDefault({{ confirmationKey: 'shared-token-key', clock: () => fixed }});
        gb.policy.setRevision(2);
        const verifiedPy = gb.verifyApprovalToken({json.dumps(py_token)}, {{
          inputHash: 'deadbeef',
          subjectId: 'agent:coder',
          approverId: 'user:alice',
        }});
        const tsToken = gb.issueApprovalToken({{
          inputHash: 'cafebabe',
          subjectId: 'agent:coder',
          approverId: 'user:bob',
          expiresInMs: 60000,
        }});
        console.log(JSON.stringify({{ verifiedPy, tsToken }}));
        """
    )

    assert ts_out["verifiedPy"] == {"valid": True, "approverId": "user:alice"}
    py_ver = gb_py.verify_approval_token(
        ts_out["tsToken"],
        input_hash="cafebabe",
        subject_id="agent:coder",
        approver_id="user:bob",
    )
    assert py_ver.valid is True
    assert py_ver.approver_id == "user:bob"


def test_cross_language_sqlite_receipt_chain_policies_delegations_and_prepared_actions(tmp_path: Path):
    db_path = tmp_path / "shared_grantbound.db"
    fixed_iso = "2026-06-01T12:00:00.000Z"
    fixed_dt = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    # Phase 1: TypeScript creates schema, policies, delegation, executes 1 action, and prepares a 2nd action
    ts_phase1 = _run_node(
        f"""
        import {{
          denyByDefault, defineCapability, subject,
          openNodeSqlite, GRANTBOUND_SQLITE_SCHEMA, SqliteGrantboundPersistence,
        }} from './dist/src/index.js';

        const fixed = new Date({json.dumps(fixed_iso)});
        const clock = () => fixed;
        const handle = openNodeSqlite({json.dumps(str(db_path))});
        handle.exec(GRANTBOUND_SQLITE_SCHEMA);
        const persistence = new SqliteGrantboundPersistence(handle.client, {{ clock }});
        const gb = denyByDefault({{ persistence, clock, confirmationKey: 'shared-db-key' }});

        const alice = subject('user:alice', {{ role: 'owner' }});
        const bot = subject('agent:bot', {{ team: 'ops' }});

        gb.register(defineCapability({{
          id: 'funds.send',
          version: '1.0',
          sensitivity: 'restricted',
          schema: {{ type: 'object' }},
          operation: 'execute',
          inputSchema: {{ type: 'object', properties: {{ amount: {{ type: 'number' }} }}, required: ['amount'] }},
          outputSchema: {{ type: 'object' }},
          sideEffects: ['payment'],
          risk: 'high',
          confirmation: 'explicit',
          idempotency: 'none',
          reversibility: 'irreversible',
          handler: async () => ({{ id: 'tx-ts-1' }}),
        }}));
        gb.register(defineCapability({{
          id: 'docs.read',
          version: '1.0',
          sensitivity: 'confidential',
          schema: {{ type: 'object' }},
          operation: 'execute',
          inputSchema: {{ type: 'object' }},
          outputSchema: {{ type: 'object' }},
          sideEffects: [],
          risk: 'low',
          confirmation: 'none',
          idempotency: 'none',
          reversibility: 'reversible',
          handler: async () => ({{ ok: true }}),
        }}));

        gb.policy.allow({{
          id: 'alice-funds',
          principal: {{ id: alice.id }},
          operation: 'execute',
          resource: {{ id: 'funds.send' }},
          conditions: [{{ field: 'input.amount', op: 'lte', value: 500 }}],
          priority: 10,
        }});
        gb.policy.allow({{
          id: 'alice-docs',
          principal: {{ id: alice.id }},
          operation: ['execute', 'delegate'],
          resource: {{ id: 'docs.read' }},
          priority: 10,
        }});
        await gb.flushPersistence();

        await gb.delegate({{
          from: alice,
          to: bot,
          capability: 'docs.read',
          operations: ['execute'],
          expiresInMs: 300000,
        }});

        const prep1 = await gb.prepare({{ subject: alice, capability: 'funds.send', input: {{ amount: 50 }}, context: {{}} }});
        const rc1 = await gb.execute({{
          ...prep1.request,
          confirmation: {{ inputHash: prep1.inputHash, confirmedBy: alice.id }},
        }});

        const prep2 = await gb.prepare({{ subject: alice, capability: 'funds.send', input: {{ amount: 75 }}, context: {{}} }});
        await gb.flushPersistence();
        handle.close();

        console.log(JSON.stringify({{
          rc1Id: rc1.id,
          rc1Hash: rc1.eventHash,
          prep2RequestId: prep2.request.requestId,
          prep2InputHash: prep2.inputHash,
        }}));
        """
    )

    # Phase 2: Python opens the SAME SQLite DB, hydrates policies/delegations/receipts, verifies TS receipt chain,
    # executes the TS-prepared action #2 with confirmation, and appends a new receipt to the chain!
    async def run_python_phase() -> str:
        handle = open_sqlite(str(db_path))
        try:
            clock = lambda: fixed_dt
            persistence = SqliteGrantboundPersistence(handle.client, clock=clock)
            gb = deny_by_default(persistence=persistence, clock=clock, confirmation_key="shared-db-key")
            gb.register(
                define_capability(
                    id="funds.send",
                    version="1.0",
                    sensitivity="restricted",
                    schema={"type": "object"},
                    operation="execute",
                    input_schema={"type": "object", "properties": {"amount": {"type": "number"}}, "required": ["amount"]},
                    output_schema={"type": "object"},
                    side_effects=["payment"],
                    risk="high",
                    confirmation="explicit",
                    idempotency="none",
                    reversibility="irreversible",
                    handler=lambda _i, _c: {"id": "tx-py-2"},
                )
            )
            await gb.hydrate()

            # Verify TS receipt hash chain in Python (delegate receipt + execute receipt = 2)!
            chain_before = gb.verify_receipt_chain()
            assert chain_before.valid is True
            assert chain_before.checked == 2

            # Hydrated delegation preserved attributes!
            bot_grants = gb.list_delegations("agent:bot")
            assert len(bot_grants) == 1
            assert bot_grants[0].from_subject.attributes == {"role": "owner"}
            assert bot_grants[0].to_subject.attributes == {"team": "ops"}

            # Execute TS-prepared action #2 in Python using TS's inputHash & requestId!
            alice = subject("user:alice", {"role": "owner"})
            rc2 = await gb.execute(
                request_id=ts_phase1["prep2RequestId"],
                subject=alice,
                capability="funds.send",
                input={"amount": 75},
                confirmation=Confirmation(input_hash=ts_phase1["prep2InputHash"], confirmed_by=alice.id),
                context={},
            )
            assert rc2.status == "succeeded"
            assert rc2.seq == 3
            assert rc2.prev_hash == ts_phase1["rc1Hash"]
            assert gb.verify_receipt_chain().valid is True
            assert gb.verify_receipt_chain().checked == 3

            # Declarative policy condition hydrated from TS still blocks amount > 500
            too_big = await gb.execute(subject=alice, capability="funds.send", input={"amount": 999}, context={})
            assert too_big.status == "denied"
            assert too_big.decision.reason_code == "NO_MATCHING_ALLOW"
            assert gb.verify_receipt_chain().valid is True
            assert gb.verify_receipt_chain().checked == 4

            await gb.flush_persistence()
            return rc2.id
        finally:
            handle.close()

    rc2_id = asyncio.run(run_python_phase())

    # Phase 3: TypeScript re-opens the SAME SQLite DB, verifies the combined TS+Python 4-receipt hash chain,
    # and confirms replaying prep2 is blocked as PREPARED_DECISION_STALE!
    ts_phase3 = _run_node(
        f"""
        import {{
          denyByDefault, defineCapability, subject,
          openNodeSqlite, SqliteGrantboundPersistence,
        }} from './dist/src/index.js';

        const fixed = new Date({json.dumps(fixed_iso)});
        const clock = () => fixed;
        const handle = openNodeSqlite({json.dumps(str(db_path))});
        const persistence = new SqliteGrantboundPersistence(handle.client, {{ clock }});
        const gb = denyByDefault({{ persistence, clock, confirmationKey: 'shared-db-key' }});

        gb.register(defineCapability({{
          id: 'funds.send',
          version: '1.0',
          sensitivity: 'restricted',
          schema: {{ type: 'object' }},
          operation: 'execute',
          inputSchema: {{ type: 'object', properties: {{ amount: {{ type: 'number' }} }}, required: ['amount'] }},
          outputSchema: {{ type: 'object' }},
          sideEffects: ['payment'],
          risk: 'high',
          confirmation: 'explicit',
          idempotency: 'none',
          reversibility: 'irreversible',
          handler: async () => ({{ id: 'should-not-run' }}),
        }}));
        await gb.hydrate();

        const verification = gb.verifyReceiptChain();
        const alice = subject('user:alice', {{ role: 'owner' }});
        const replay = await gb.execute({{
          requestId: {json.dumps(ts_phase1["prep2RequestId"])},
          subject: alice,
          capability: 'funds.send',
          input: {{ amount: 75 }},
          confirmation: {{ inputHash: {json.dumps(ts_phase1["prep2InputHash"])}, confirmedBy: alice.id }},
          context: {{}},
        }});
        handle.close();

        console.log(JSON.stringify({{
          verification,
          receiptIds: gb.receipts.all().map(r => r.id),
          replayStatus: replay.status,
          replayReason: replay.decision.reasonCode,
        }}));
        """
    )

    assert ts_phase3["verification"]["valid"] is True
    assert ts_phase3["verification"]["checked"] == 4
    assert ts_phase1["rc1Id"] in ts_phase3["receiptIds"]
    assert rc2_id in ts_phase3["receiptIds"]
    assert ts_phase3["replayStatus"] == "denied"
    assert ts_phase3["replayReason"] == "PREPARED_DECISION_STALE"
