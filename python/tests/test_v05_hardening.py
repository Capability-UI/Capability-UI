"""Port of test/v05-hardening.test.ts — guardrails, confirmation binding, JSON delegations, restart durability, ReDoS, MCP 2025, WebMCP."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import pytest

from grantbound import (
    GRANTBOUND_SQLITE_SCHEMA,
    AuthorizationRequest,
    Confirmation,
    Policy,
    PostgresPersistence,
    Resource,
    ResourceRef,
    SqliteGrantboundPersistence,
    WebMcpBridgeOptions,
    bind_web_mcp_context,
    budget_cap,
    conditions,
    create_mcp_server,
    define_capability,
    deny_by_default,
    is_safe_regex_pattern,
    migrate_sqlite_grantbound_schema,
    mount_mcp_async,
    open_sqlite,
    rate_limit,
    redact,
    require_human_review,
    subject,
)


def test_v05_p0_guardrail_escalates_without_widening_or_overriding_deny():
    async def run():
        gb = deny_by_default(max_custom_policy_priority=49)
        bot = subject("agent:worker")
        sub_bot = subject("agent:sub")
        human = subject("user:alice")

        gb.register(
            define_capability(
                id="shell.exec",
                version="1.0",
                sensitivity="restricted",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object", "properties": {"cmd": {"type": "string"}}, "required": ["cmd"]},
                output_schema={"type": "object"},
                side_effects=["shell"],
                risk="high",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"ran": True},
            )
        )

        gb.policy.guardrail(
            id="external-input-guardrail",
            principal={"any": True},
            operation="execute",
            resource={"id": "shell.*"},
            conditions=[conditions.provenance_present("external_input")],
            obligations=[require_human_review()],
            priority=50,
        )

        with pytest.raises(ValueError, match="GB_POLICY_PRIORITY_RESERVED"):
            gb.policy.allow(
                id="evil-override",
                principal={"id": sub_bot.id},
                operation="execute",
                resource={"id": "shell.exec"},
                priority=60,
            )

        tainted_no_allow = gb.authorize_sync(
            subject=sub_bot,
            operation="execute",
            resource={"id": "shell.exec"},
            context={"provenance": ["external_input"]},
        )
        assert tainted_no_allow.effect == "deny"
        assert tainted_no_allow.reason_code == "NO_MATCHING_ALLOW"

        gb.policy.allow(id="allow-bot", principal={"id": bot.id}, operation="execute", resource={"id": "shell.exec"}, priority=10)
        gb.policy.deny(id="deny-bot-low-prio", principal={"id": bot.id}, operation="execute", resource={"id": "shell.exec"}, priority=5)
        denied_despite_higher = gb.authorize_sync(
            subject=bot,
            operation="execute",
            resource={"id": "shell.exec"},
            context={"provenance": ["external_input"]},
        )
        assert denied_despite_higher.effect == "deny"
        assert denied_despite_higher.reason_code == "EXPLICIT_DENY"

        gb.policy.remove("deny-bot-low-prio")
        clean_dec = gb.authorize_sync(subject=bot, operation="execute", resource={"id": "shell.exec"}, context={})
        assert clean_dec.effect == "allow"
        assert not any(o.get("type") == "human_review" for o in clean_dec.obligations)

        tainted_dec = gb.authorize_sync(
            subject=bot, operation="execute", resource={"id": "shell.exec"}, context={"provenance": ["external_input"]}
        )
        assert tainted_dec.effect == "allow"
        assert any(o.get("type") == "human_review" for o in tainted_dec.obligations)

        blocked = await gb.execute(subject=bot, capability="shell.exec", input={"cmd": "ls"}, context={"provenance": ["external_input"]})
        assert blocked.status == "denied"
        assert blocked.decision.reason_code == "CONFIRMATION_REQUIRED"

        prepared = await gb.prepare(subject=bot, capability="shell.exec", input={"cmd": "ls"}, context={"provenance": ["external_input"]})
        assert prepared.requires_confirmation is True
        approved = await gb.execute(
            request_id=prepared.request.request_id,
            subject=bot,
            capability="shell.exec",
            input={"cmd": "ls"},
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=human.id, approver_subject=human),
            context={"provenance": ["external_input"]},
        )
        assert approved.status == "succeeded"

    asyncio.run(run())


def test_v05_p0_confirmation_hash_binding_and_replay_protection_without_request_id():
    async def run():
        gb = deny_by_default(confirmation_key="stable-host-key")
        alice = subject("user:alice")
        bob = subject("user:bob")
        calls = 0

        async def transfer(_i, _c):
            nonlocal calls
            calls += 1
            return {"call": calls}

        gb.register(
            define_capability(
                id="funds.transfer",
                version="1.0",
                sensitivity="restricted",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object", "properties": {"amount": {"type": "number"}}, "required": ["amount"]},
                output_schema={"type": "object"},
                side_effects=["payment"],
                risk="critical",
                confirmation="explicit",
                idempotency="none",
                reversibility="irreversible",
                handler=transfer,
            )
        )
        gb.policy.allow(id="allow-all", principal={"type": "user"}, operation="execute", resource={"id": "funds.transfer"}, priority=10)

        prepared = await gb.prepare(
            subject=alice,
            capability="funds.transfer",
            input={"amount": 100},
            scope={"workspace": "ws-a"},
            purpose="invoice",
            context={},
        )

        bob_attempt = await gb.execute(
            subject=bob,
            capability="funds.transfer",
            input={"amount": 100},
            scope={"workspace": "ws-a"},
            purpose="invoice",
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=bob.id),
            context={},
        )
        assert bob_attempt.status == "denied"
        assert bob_attempt.decision.reason_code == "CONFIRMATION_REQUIRED"

        wrong_scope = await gb.execute(
            subject=alice,
            capability="funds.transfer",
            input={"amount": 100},
            scope={"workspace": "ws-b"},
            purpose="invoice",
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=alice.id),
            context={},
        )
        assert wrong_scope.status == "denied"

        first = await gb.execute(
            subject=alice,
            capability="funds.transfer",
            input={"amount": 100},
            scope={"workspace": "ws-a"},
            purpose="invoice",
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=alice.id),
            context={},
        )
        assert first.status == "succeeded"
        assert calls == 1

        replay = await gb.execute(
            subject=alice,
            capability="funds.transfer",
            input={"amount": 100},
            scope={"workspace": "ws-a"},
            purpose="invoice",
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=alice.id),
            context={},
        )
        assert replay.status == "denied"
        assert replay.decision.reason_code == "PREPARED_DECISION_STALE"
        assert calls == 1

        tok = gb.issue_approval_token(input_hash=prepared.input_hash, subject_id=alice.id, approver_id=bob.id)
        assert gb.verify_approval_token(tok, input_hash=prepared.input_hash, subject_id=alice.id, approver_id=bob.id).valid is True
        assert gb.verify_approval_token(tok, input_hash=prepared.input_hash, subject_id=bob.id).valid is False

    asyncio.run(run())


def test_v05_p0_json_deserialized_delegations_mutations_rejected_and_intermediate_denies():
    async def run():
        gb = deny_by_default()
        alice = subject("user:alice")
        orchestrator = subject("agent:orchestrator")
        worker = subject("agent:worker")

        gb.register(
            define_capability(
                id="docs.publish",
                version="1.0",
                sensitivity="confidential",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["publish"],
                risk="medium",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"published": True},
            )
        )
        gb.policy.allow(id="alice-all", principal={"id": alice.id}, operation=["execute", "delegate"], resource={"id": "docs.publish"}, priority=10)

        g1 = await gb.delegate(from_subject=alice, to_subject=orchestrator, capability="docs.publish", operations=["execute"], expires_in_ms=60_000, max_depth=2)
        g2 = await gb.delegate(from_subject=orchestrator, to_subject=worker, capability="docs.publish", operations=["execute"], expires_in_ms=30_000, parent_grant_id=g1.id, max_depth=0)

        g2.operations.append("delete")
        assert gb.list_delegations(worker.id)[0].operations == ["execute"]

        json_clone = json.loads(json.dumps(gb.list_delegations(worker.id)[0].to_dict()))
        ok = await gb.execute(subject=worker, capability="docs.publish", input={}, delegation=json_clone, context={})
        assert ok.status == "succeeded"

        tampered = {**json_clone, "capability": "*"}
        bad = await gb.execute(subject=worker, capability="docs.publish", input={}, delegation=tampered, context={})
        assert bad.status == "denied"
        assert bad.decision.reason_code == "INVALID_DELEGATION"

        gb.policy.deny(id="deny-orch", principal={"id": orchestrator.id}, operation="execute", resource={"id": "docs.publish"}, priority=20)
        blocked_by_intermediate = await gb.execute(subject=worker, capability="docs.publish", input={}, delegation=json_clone, context={})
        assert blocked_by_intermediate.status == "denied"

    asyncio.run(run())


def test_v05_p0_p1_persistent_receipt_sink_hash_chain_sign_policy_persistence_and_restart():
    async def run():
        now_dt = [datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)]
        clock = lambda: now_dt[0]
        handle = open_sqlite(":memory:")
        try:
            handle.exec(GRANTBOUND_SQLITE_SCHEMA)
            persistence = SqliteGrantboundPersistence(handle.client, clock=clock)

            svc = subject("service:billing", {"role": "billing_admin", "department": "finance", "clearance": 3})
            worker = subject("agent:bot", {"team": "ops"})

            gb1 = deny_by_default(
                persistence=persistence,
                clock=clock,
                confirmation_key="durable-test-key",
                sign_receipt=lambda r: f"sig:{r.id}:{r.status}",
            )

            reversed_count = 0
            archive_cap = define_capability(
                id="record.archive",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["archive"],
                risk="medium",
                confirmation="none",
                idempotency="none",
                reversibility="reversible",
                reverse_capability="record.restore",
                handler=lambda _i, _c: {"archived": True},
            )

            async def restore_handler(_i, _c):
                nonlocal reversed_count
                reversed_count += 1
                return {"restored": reversed_count}

            restore_cap = define_capability(
                id="record.restore",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["restore"],
                risk="medium",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=restore_handler,
            )

            gb1.register(archive_cap)
            gb1.register(restore_cap)
            gb1.policy.allow(id="svc-archive", principal={"id": svc.id}, operation=["execute", "delegate"], resource={"id": "record.*"}, priority=10)
            gb1.policy.allow(id="svc-archive", principal={"id": svc.id}, operation=["execute", "delegate"], resource={"id": "record.*"}, priority=15)
            assert len([p for p in gb1.policy.list() if p.id == "svc-archive"]) == 1

            await gb1.delegate(from_subject=svc, to_subject=worker, capability="record.archive", operations=["execute"], expires_in_ms=60_000)
            await gb1.flush_persistence()

            exec_receipt = await gb1.execute(subject=svc, capability="record.archive", input={}, context={})
            assert exec_receipt.status == "succeeded"
            assert exec_receipt.signature == f"sig:{exec_receipt.id}:succeeded"
            assert isinstance(exec_receipt.event_hash, str)
            assert gb1.verify_receipt_chain().valid is True

            rev1 = await gb1.reverse(exec_receipt.id, subject=svc, context={})
            assert rev1.status == "succeeded"
            assert reversed_count == 1

            gb2 = deny_by_default(persistence=persistence, clock=clock, confirmation_key="durable-test-key")
            gb2.register(archive_cap)
            gb2.register(restore_cap)
            await gb2.hydrate()

            assert any(p.id == "svc-archive" for p in gb2.policy.list())
            assert gb2.policy.version() != "policy-1"

            hydrated_grants = gb2.list_delegations(worker.id)
            assert len(hydrated_grants) == 1
            assert hydrated_grants[0].from_subject.type == "service"
            assert hydrated_grants[0].from_subject.attributes == {"role": "billing_admin", "department": "finance", "clearance": 3}
            assert hydrated_grants[0].to_subject.attributes == {"team": "ops"}

            assert len(gb2.receipts.all()) >= 2
            assert gb2.verify_receipt_chain().valid is True

            rev_replay = await gb2.reverse(exec_receipt.id, subject=svc, context={})
            assert rev_replay.status == "denied"
            assert rev_replay.decision.reason_code == "RECEIPT_ALREADY_REVERSED"
            assert reversed_count == 1

            now_dt[0] = now_dt[0] + timedelta(seconds=120)
            assert len(await persistence.delegations(worker.id)) == 0
        finally:
            handle.close()

    asyncio.run(run())


def test_v05_p1_read_enforces_fields_within_quotas_and_execute_with_result_applies_redact():
    async def run():
        gb = deny_by_default()
        alice = subject("user:alice")

        gb.register(Resource(id="crm.contacts", type="data", version="1.0", sensitivity="confidential", schema={"type": "object"}, read=lambda _r: [{"name": "Jane", "ssn": "123-45-6789"}]))
        gb.policy.allow(
            id="read-contacts",
            principal={"id": alice.id},
            operation="read",
            resource={"id": "crm.contacts"},
            conditions=[conditions.fields_within(["name", "email"])],
            obligations=[rate_limit(1, 60_000), budget_cap(2), redact(["ssn"])],
            priority=10,
        )

        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW"):
            await gb.read(subject=alice, resource="crm.contacts", fields=["ssn"], context={})

        res = await gb.read(subject=alice, resource="crm.contacts", fields=["name"], context={"budgetUnits": 2})
        assert res.items == [{"name": "Jane"}]

        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED:RATE_LIMIT_EXCEEDED"):
            await gb.read(subject=alice, resource="crm.contacts", fields=["name"], context={})

        gb.register(
            define_capability(
                id="crm.export",
                version="1.0",
                sensitivity="confidential",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"email": "a@b.com", "secret": "top-secret"},
            )
        )
        gb.policy.allow(
            id="exec-export",
            principal={"id": alice.id},
            operation="execute",
            resource={"id": "crm.export"},
            obligations=[redact(["secret"])],
            priority=10,
        )
        out = await gb.execute_with_result(subject=alice, capability="crm.export", input={}, context={})
        assert out.result == {"email": "a@b.com"}

    asyncio.run(run())


def test_v05_p1_redos_validator_fail_closed_neq_overnight_time_between_and_postgres_parity():
    async def run():
        assert is_safe_regex_pattern("^(a|aa)+$") is False
        assert is_safe_regex_pattern("((a+))+") is False
        assert is_safe_regex_pattern("^[a-z0-9_-]{1,32}$") is True

        cond = conditions.time_between(22, 6)
        assert callable(cond)

        def req_at(iso: str) -> AuthorizationRequest:
            return AuthorizationRequest(
                subject=subject("user:a"),
                operation="read",
                resource=ResourceRef(id="x"),
                context={"now": datetime.fromisoformat(iso.replace("Z", "+00:00"))},
            )

        assert cond(req_at("2026-06-01T23:30:00.000Z")) is True
        assert cond(req_at("2026-06-01T03:00:00.000Z")) is True
        assert cond(req_at("2026-06-01T14:00:00.000Z")) is False

        gb = deny_by_default()
        alice = subject("user:alice")
        gb.policy.allow(
            id="neq-rule",
            principal={"id": alice.id},
            operation="execute",
            resource={"id": "job.run"},
            conditions=[{"field": "input.env", "op": "neq", "value": "prod"}],
            priority=10,
        )
        assert gb.authorize_sync(subject=alice, operation="execute", resource={"id": "job.run"}, proposed_input={}, context={}).effect == "deny"
        assert gb.authorize_sync(subject=alice, operation="execute", resource={"id": "job.run"}, proposed_input={"env": "staging"}, context={}).effect == "allow"

        executed_sql: list[str] = []

        class MockPg:
            async def query(self, sql, values=()):
                executed_sql.append(sql)
                return {"rows": []}

        pg = PostgresPersistence(MockPg())
        await pg.save_resource(Resource(id="vault.items", type="data", version="1.0", sensitivity="restricted", schema={"type": "object"}))
        await pg.save_policy(Policy(id="wildcard-pol", effect="escalate", principal={"any": True}, operation="execute", resource=ResourceRef(id="vault.*"), priority=50, system=True))
        await pg.delete_policy("wildcard-pol")
        assert any("insert into gb_resources" in s.lower() for s in executed_sql)
        assert any("insert into gb_policies" in s.lower() for s in executed_sql)
        assert any("update gb_policies set active = false" in s.lower() for s in executed_sql)

    asyncio.run(run())


def test_v05_p1_sqlite_migration_preserves_v04_columns_on_rebuild():
    async def run():
        handle = open_sqlite(":memory:")
        try:
            handle.exec(
                """
                create table gb_receipts (
                  id text primary key,
                  request_id text not null,
                  status text not null,
                  actor_id text not null,
                  actor_type text not null,
                  on_behalf_of text,
                  delegation_chain text,
                  approved_by text,
                  provenance text,
                  capability_id text not null,
                  operation text,
                  resource_refs text,
                  input_hash text not null,
                  decision text not null,
                  result_summary text,
                  reversible_by text,
                  created_at text not null
                );
                """
            )
            decision = json.dumps(
                {"requestId": "r1", "effect": "allow", "reasonCode": "ALLOWED", "matchedPolicies": [], "obligations": [], "policyVersion": "policy-1"}
            )
            await handle.client.query(
                "insert into gb_receipts (id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, result_summary, reversible_by, created_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    "rc-1",
                    "req-1",
                    "succeeded",
                    "agent:a",
                    "agent",
                    json.dumps({"id": "user:u", "type": "user"}),
                    json.dumps(["g1"]),
                    "user:approver",
                    json.dumps(["external_input"]),
                    "mail.send",
                    "execute",
                    json.dumps([{"id": "mail.send"}]),
                    "h1",
                    decision,
                    json.dumps({"ok": True}),
                    "mail.undo",
                    "2026-01-01T00:00:00.000Z",
                ],
            )
            await migrate_sqlite_grantbound_schema(handle)
            p = SqliteGrantboundPersistence(handle.client)
            migrated = (await p.receipts())[0]
            assert migrated.approved_by == "user:approver"
            assert migrated.delegation_chain == ["g1"]
            assert migrated.reversible_by == "mail.undo"
            assert migrated.provenance == ["external_input"]
        finally:
            handle.close()

    asyncio.run(run())


def test_v05_p1_mcp_2025_tools_prepare_ping_structured_content_stale_unregister_and_webmcp_bridge():
    async def run():
        gb = deny_by_default()
        alice = subject("user:alice")
        gb.register(
            define_capability(
                id="calc.add",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}, "required": ["a", "b"]},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda inp, _c: {"sum": inp["a"] + inp["b"]},
            )
        )
        gb.policy.allow(id="secret-policy-name", principal={"id": alice.id}, operation=["discover", "execute"], resource={"id": "calc.add"}, priority=10)

        server = create_mcp_server(grantbound=gb, name="test-mcp", authenticate=lambda _r: alice)
        ping = await server.handle({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert ping["result"] == {}

        prep = await server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/prepare", "params": {"name": "calc.add", "arguments": {"a": 2, "b": 3}}})
        prep_res = prep["result"]
        assert prep_res["requiresConfirmation"] is False
        assert prep_res["requestId"]

        call = await server.handle(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calc.add", "arguments": {"a": 2, "b": 3}, "requestId": prep_res["requestId"]}}
        )
        call_res = call["result"]
        assert call_res["isError"] is False
        assert call_res["structuredContent"]["result"]["sum"] == 5
        assert call_res["structuredContent"]["receipt"]["decision"]["matchedPolicies"] == []
        assert call_res["structuredContent"]["receipt"]["decision"]["policyVersion"] == "redacted"

        remote_tools = [{"name": "t1", "description": "tool 1"}, {"name": "t2", "description": "tool 2"}]

        class DynamicRemote:
            async def initialize(self):
                return {}

            async def list_resources(self, context=None):
                return {"resources": []}

            async def read_resource(self, uri, context=None):
                return {}

            async def list_tools(self, goal="", context=None):
                return {"tools": remote_tools}

            async def call_tool(self, name, args=None, ctx=None):
                return {"ok": True}

        mounted = await mount_mcp_async(gb, DynamicRemote(), namespace="ext")
        assert gb.get_resource("ext.t1") is not None
        assert gb.get_resource("ext.t2") is not None
        remote_tools = [{"name": "t1", "description": "tool 1"}]
        await mounted.sync()
        assert gb.get_resource("ext.t1") is not None
        assert gb.get_resource("ext.t2") is None

        registered: dict[str, dict] = {}

        class MockModelContext:
            def register_tool(self, tool, *, signal=None):
                rec = {"tool": tool, "aborted": False}
                if signal is not None:
                    signal.add_event_listener("abort", lambda: rec.__setitem__("aborted", True))
                registered[tool.name] = rec

            def unregister_tool(self, name):
                registered.pop(name, None)

        bound = await bind_web_mcp_context(MockModelContext(), WebMcpBridgeOptions(grantbound=gb, subject=alice))
        assert "calc.add" in registered
        exec_out = await registered["calc.add"]["tool"].execute({"a": 4, "b": 6})
        assert exec_out.result == {"sum": 10}

        gb.policy.remove("secret-policy-name")
        await asyncio.sleep(0.015)
        assert "calc.add" not in registered
        bound.dispose()

    asyncio.run(run())
