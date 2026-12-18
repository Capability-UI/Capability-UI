"""Port of test/core.test.ts — core authorization, projection, confirmation, delegation, receipts, and MCP."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
import pytest

from grantbound import (
    ANONYMOUS_ACTOR,
    GRANTBOUND_POSTGRES_SCHEMA,
    OPERATIONS,
    ActorRef,
    Capability,
    Confirmation,
    Decision,
    Grantbound,
    MCPPrompt,
    MemoryActionTokenService,
    MemoryReceiptSink,
    PostgresPersistence,
    Receipt,
    Resource,
    ResourceRef,
    Subject,
    capability_to_tool,
    canonical_confirmation_hash,
    canonical_input_hash,
    create_mcp_server,
    define_capability,
    hashes_match,
    pick_ids_and_counts,
    scrub_receipts_for_resource,
    strip_receipt_content,
    subject,
    to_iso_ms,
)

john = Subject(
    id="user:john",
    type="user",
    authenticated=True,
    attributes={"role": "owner", "workspaceId": "acme"},
)
other = Subject(
    id="user:other",
    type="user",
    authenticated=True,
    attributes={"role": "member", "workspaceId": "other"},
)


def make_notes(read_fn=None) -> Resource:
    return Resource(
        id="notes.john",
        type="data",
        version="1.0",
        sensitivity="personal",
        owner=john.id,
        schema={"type": "object", "properties": {"title": {"type": "string"}}},
        read=read_fn,
    )


def send_mail(handler, *, confirmation="explicit", idempotency="required", input_schema=None) -> Capability:
    return Capability(
        id="mail.send",
        type="capability",
        version="1.0",
        operation="execute",
        sensitivity="confidential",
        schema={"type": "object"},
        input_schema=input_schema or {"type": "object"},
        output_schema={"type": "object"},
        side_effects=["external_message"],
        risk="high",
        confirmation=confirmation,
        idempotency=idempotency,
        reversibility="irreversible",
        handler=handler,
    )


def test_denies_by_default_and_returns_a_reason():
    async def run():
        gb = Grantbound()
        gb.register(make_notes())
        decision = await gb.authorize(subject=other, operation="read", resource={"id": "notes.john"}, context={})
        assert decision.effect == "deny"
        assert decision.reason_code == "NO_MATCHING_ALLOW"

    asyncio.run(run())


def test_projects_only_discoverable_resources_and_allowed_capabilities():
    async def run():
        gb = Grantbound()
        gb.register(make_notes())
        gb.policy.allow(id="john-discover-notes", principal={"id": john.id}, operation="discover", resource={"id": "notes.john"}, priority=10)
        gb.policy.allow(id="john-read-notes", principal={"id": john.id}, operation="read", resource={"id": "notes.john"}, priority=10)
        view = await gb.project(subject=john, goal="read notes", context={})
        assert len(view.resources) == 1
        assert view.resources[0].ref.id == "notes.john"
        assert view.resources[0].visibility == "readable"

    asyncio.run(run())


def test_deny_overrides_allow_at_equal_priority():
    async def run():
        gb = Grantbound()
        gb.register(make_notes())
        gb.policy.allow(id="allow", principal={"id": john.id}, operation="read", resource={"id": "notes.john"}, priority=10)
        gb.policy.deny(id="deny", principal={"id": john.id}, operation="read", resource={"id": "notes.john"}, priority=10)
        result = await gb.authorize(subject=john, operation="read", resource={"id": "notes.john"}, context={})
        assert result.effect == "deny"
        assert result.reason_code == "EXPLICIT_DENY"

    asyncio.run(run())


def test_execute_validates_authorization_and_writes_a_receipt():
    async def run():
        calls = 0

        async def handler(_inp, _ctx):
            nonlocal calls
            calls += 1
            return {"providerId": "m1"}

        gb = Grantbound()
        gb.register(send_mail(handler))
        gb.policy.allow(id="john-mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        receipt = await gb.execute(
            subject=john,
            capability="mail.send",
            input={"to": ["a@example.com"], "body": "Hello"},
            idempotency_key="mail-test-1",
            confirmation=Confirmation(input_hash="wrong", confirmed_by=john.id),
            context={},
        )
        assert receipt.status == "denied"
        assert calls == 0
        assert len(gb.receipts.all()) == 1

    asyncio.run(run())


def test_execute_invokes_allowed_capability_with_matching_confirmation():
    async def run():
        seen = []

        async def handler(inp, _ctx):
            seen.append(inp)
            return {"sent": True}

        gb = Grantbound()
        gb.register(send_mail(handler))
        gb.policy.allow(id="john-mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        payload = {"to": ["a@example.com"], "body": "Hello"}
        prepared = await gb.prepare(subject=john, capability="mail.send", input=payload, context={})
        receipt = await gb.execute(
            subject=john,
            capability="mail.send",
            input=payload,
            idempotency_key="mail-test-2",
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=john.id),
            context={},
        )
        assert receipt.status == "succeeded"
        assert receipt.operation == "execute"
        assert seen == [payload]
        assert "input" not in receipt.to_dict()

    asyncio.run(run())


def test_policy_scope_must_match_request_scope():
    async def run():
        gb = Grantbound()
        gb.register(make_notes())
        gb.policy.allow(
            id="acme-read",
            principal={"id": john.id},
            operation="read",
            resource={"id": "notes.john"},
            scope={"workspaceId": "acme"},
            priority=10,
        )
        denied = await gb.authorize(
            subject=john, operation="read", resource={"id": "notes.john"}, scope={"workspaceId": "other"}, context={}
        )
        assert denied.effect == "deny"

    asyncio.run(run())


def test_read_applies_redact_obligations_before_returning_records():
    async def run():
        gb = Grantbound()
        gb.register(make_notes(read_fn=lambda _r: [{"title": "Brief", "secret": "hidden"}]))
        gb.policy.allow(
            id="john-read",
            principal={"id": john.id},
            operation="read",
            resource={"id": "notes.john"},
            obligations=[{"type": "redact", "fields": ["secret"]}],
            priority=10,
        )
        result = await gb.read(subject=john, resource="notes.john", context={})
        assert result.items == [{"title": "Brief"}]

    asyncio.run(run())


def test_delegation_attenuates_recipient_scope():
    async def run():
        gb = Grantbound()
        gb.register(make_notes())
        gb.policy.allow(id="john-delegate", principal={"id": john.id}, operation=["read", "delegate"], resource={"id": "notes.john"}, priority=10)
        grant = await gb.delegate(
            from_subject=john,
            to_subject=other,
            capability="notes.john",
            operations=["read"],
            scope={"fields": ["title"]},
            purpose="briefing",
            expires_in_ms=60_000,
        )
        assert grant.to_subject.id == other.id
        assert grant.scope["fields"] == ["title"]

    asyncio.run(run())


def test_rejects_unauthenticated_protected_requests():
    async def run():
        gb = Grantbound()
        gb.register(make_notes())
        anonymous = Subject(id=john.id, type=john.type, authenticated=False, attributes=dict(john.attributes))
        decision = await gb.authorize(subject=anonymous, operation="read", resource={"id": "notes.john"}, context={})
        assert decision.reason_code == "NO_ACCOUNT"

    asyncio.run(run())


def test_canonicalizes_nested_input_keys_for_confirmation():
    async def run():
        calls = 0

        async def handler(_inp, _ctx):
            nonlocal calls
            calls += 1
            return {"ok": True}

        gb = Grantbound()
        gb.register(send_mail(handler, input_schema={"type": "object"}))
        gb.policy.allow(id="mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        first = {"message": {"subject": "Hi", "body": "Hello"}}
        prepared = await gb.prepare(subject=john, capability="mail.send", input=first, context={})
        reordered = {"message": {"body": "Hello", "subject": "Hi"}}
        result = await gb.execute(
            prepared.request,
            input=reordered,
            idempotency_key="mail-test-3",
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=john.id),
        )
        assert result.status == "succeeded"
        assert calls == 1

    asyncio.run(run())


def test_rejects_execution_after_prepared_policy_version_becomes_stale():
    async def run():
        gb = Grantbound()
        gb.register(send_mail(lambda _i, _c: {"ok": True}))
        gb.policy.allow(id="mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        prepared = await gb.prepare(
            subject=john, capability="mail.send", input={"to": ["a@example.com"], "body": "Hi"}, context={}
        )
        gb.policy.deny(id="revoked", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=20)
        result = await gb.execute(
            prepared.request,
            idempotency_key="mail-test-4",
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=john.id),
        )
        assert result.decision.reason_code == "PREPARED_DECISION_STALE"

    asyncio.run(run())


def test_enforces_stored_delegation_grants_during_execution():
    async def run():
        calls = 0

        async def handler(_inp, _ctx):
            nonlocal calls
            calls += 1
            return {"ok": True}

        gb = Grantbound()
        gb.register(
            define_capability(
                id="notes.read",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="reversible",
                handler=handler,
            )
        )
        gb.policy.allow(id="delegate", principal={"id": john.id}, operation=["execute", "delegate"], resource={"id": "notes.read"}, priority=10)
        grant = await gb.delegate(
            from_subject=john,
            to_subject=other,
            capability="notes.read",
            operations=["execute"],
            purpose="briefing",
            expires_in_ms=60_000,
        )
        result = await gb.execute(
            subject=other, capability="notes.read", input={}, purpose="briefing", delegation=grant, context={}
        )
        assert result.status == "succeeded"
        assert calls == 1

    asyncio.run(run())


def test_serves_authorized_tools_through_mcp_json_rpc():
    async def run():
        gb = Grantbound()
        gb.register(
            define_capability(
                id="notes.summarize",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="reversible",
                handler=lambda _i, _c: {"summary": "done"},
            )
        )
        gb.policy.allow(id="mcp-tool", principal={"id": "service:mcp"}, operation="execute", resource={"id": "notes.summarize"}, priority=10)
        server = create_mcp_server(name="test", grantbound=gb, authenticate=lambda _r: subject("service:mcp"))
        response = await server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert len(response["result"]["tools"]) == 1

    asyncio.run(run())


def test_issues_and_enforces_subject_bound_action_token():
    async def run():
        gb = Grantbound()
        gb.register(send_mail(lambda _i, _c: {"sent": True}, confirmation="none"))
        gb.policy.allow(id="john-mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        view = await gb.project(subject=john, context={})
        token = view.capabilities[0].action_token
        assert token
        denied = await gb.execute(
            subject=other, capability="mail.send", input={}, action_token=token, idempotency_key="token-test", context={}
        )
        assert denied.status == "denied"
        assert denied.decision.reason_code == "INVALID_ACTION_TOKEN"

    asyncio.run(run())


def test_queries_in_memory_receipts_by_actor_and_capability():
    async def run():
        gb = Grantbound()
        gb.register(make_notes(read_fn=lambda _r: [{"title": "Brief"}]))
        gb.policy.allow(id="john-read", principal={"id": john.id}, operation="read", resource={"id": "notes.john"}, priority=10)
        await gb.read(subject=john, resource="notes.john", context={})
        receipts = gb.receipts.find({"actorId": john.id, "capability": "notes.john"})
        assert len(receipts) == 1

    asyncio.run(run())


def test_action_token_service_binds_audience_and_policy_version():
    service = MemoryActionTokenService()
    now = datetime.now(timezone.utc)
    token = service.issue(
        capability_id="mail.send",
        subject_id=john.id,
        policy_version="policy-1",
        audience="web",
        issued_at=to_iso_ms(now),
        expires_at=to_iso_ms(now + timedelta(seconds=60)),
    )
    service.verify(token, capability_id="mail.send", subject_id=john.id, policy_version="policy-1", audience="web")
    with pytest.raises(ValueError, match="INVALID_ACTION_TOKEN"):
        service.verify(token, capability_id="mail.send", subject_id=john.id, policy_version="policy-2", audience="web")


def test_postgres_persistence_uses_parameterized_receipt_writes():
    async def run():
        calls = []

        class MockDb:
            async def query(self, sql, values=()):
                calls.append((sql, list(values)))
                return {"rows": []}

        store = PostgresPersistence(MockDb())
        await store.append_receipt(
            Receipt(
                id="r1",
                status="denied",
                actor=ActorRef(id=john.id, type=john.type),
                capability="mail.send",
                input_hash="hash",
                decision=Decision(
                    request_id="req",
                    effect="deny",
                    reason_code="NO_MATCHING_ALLOW",
                    matched_policies=[],
                    obligations=[],
                    policy_version="policy-1",
                ),
                created_at=to_iso_ms(datetime.now(timezone.utc)),
            )
        )
        receipt_insert = next((c for c in calls if "insert into gb_receipts" in c[0].lower()), None)
        assert receipt_insert is not None
        assert "values ($1,$2" in receipt_insert[0].lower()
        assert receipt_insert[1][0] == "r1"
        assert "create table if not exists gb_prepared_actions" in GRANTBOUND_POSTGRES_SCHEMA
        assert "create table if not exists gb_delegation_grants" in GRANTBOUND_POSTGRES_SCHEMA

    asyncio.run(run())


def test_rejects_required_idempotency_actions_without_a_key():
    async def run():
        gb = Grantbound()
        gb.register(send_mail(lambda _i, _c: {"sent": True}))
        gb.policy.allow(id="john-mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        receipt = await gb.execute(
            subject=john, capability="mail.send", input={"to": ["a@example.com"], "body": "Hi"}, context={}
        )
        assert receipt.status == "denied"
        assert receipt.decision.reason_code == "IDEMPOTENCY_KEY_REQUIRED"

    asyncio.run(run())


def test_returns_same_receipt_for_duplicate_idempotency_key():
    async def run():
        calls = 0

        async def handler(_i, _c):
            nonlocal calls
            calls += 1
            return {"sent": True}

        gb = Grantbound()
        gb.register(send_mail(handler, confirmation="none"))
        gb.policy.allow(id="john-mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        kwargs = dict(
            subject=john,
            capability="mail.send",
            input={"to": ["a@example.com"], "body": "Hi"},
            idempotency_key="same-key",
            context={},
        )
        first = await gb.execute(**kwargs)
        second = await gb.execute(**kwargs)
        assert first.id == second.id
        assert calls == 1

    asyncio.run(run())


def test_mcp_exposes_prompts_and_session_metadata():
    async def run():
        gb = Grantbound()
        server = create_mcp_server(
            name="test",
            grantbound=gb,
            authenticate=lambda _r: john,
            prompts=[MCPPrompt(name="brief", description="Make a brief", get=lambda args, _s: {"args": args})],
        )
        initialized = await server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert initialized["result"]["_grantbound"]["session"]["transport"] == "streamable_http"
        listed = await server.handle({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"})
        assert len(listed["result"]["prompts"]) == 1
        prompt = await server.handle(
            {"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "brief", "arguments": {"topic": "Grantbound"}}}
        )
        assert prompt["result"] == {"args": {"topic": "Grantbound"}}

    asyncio.run(run())


def test_uses_injected_clock_and_nonce_providers():
    async def run():
        gb = Grantbound(
            clock=lambda: datetime(2030, 1, 1, tzinfo=timezone.utc),
            nonce=lambda: "fixed-id",
        )
        decision = await gb.authorize(subject=john, operation="read", resource={"id": "missing"}, context={})
        assert decision.request_id == "fixed-id"

    asyncio.run(run())


def test_capability_description_propagates_to_authorized_view_and_tool_mapping():
    async def run():
        gb = Grantbound()
        gb.register(
            define_capability(
                id="notes.summarize",
                version="1.0",
                sensitivity="personal",
                description="Summarize a note into a short abstract.",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="reversible",
                handler=lambda _i, _c: {"summary": "done"},
            )
        )
        gb.policy.allow(id="john-summarize", principal={"id": john.id}, operation="execute", resource={"id": "notes.summarize"}, priority=10)
        view = await gb.project(subject=john, context={})
        authorized = next((c for c in view.capabilities if c.id == "notes.summarize"), None)
        assert authorized is not None
        assert authorized.description == "Summarize a note into a short abstract."
        assert capability_to_tool(authorized)["description"] == "Summarize a note into a short abstract."

    asyncio.run(run())


def test_tool_mapping_falls_back_to_synthesized_description():
    async def run():
        gb = Grantbound()
        gb.register(
            define_capability(
                id="notes.archive",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="medium",
                confirmation="none",
                idempotency="none",
                reversibility="reversible",
                handler=lambda _i, _c: {"archived": True},
            )
        )
        gb.policy.allow(id="john-archive", principal={"id": john.id}, operation="execute", resource={"id": "notes.archive"}, priority=10)
        view = await gb.project(subject=john, context={})
        authorized = next((c for c in view.capabilities if c.id == "notes.archive"), None)
        assert authorized is not None
        assert authorized.description is None
        assert capability_to_tool(authorized)["description"] == "notes.archive (medium risk)"

    asyncio.run(run())


def test_executes_separately_authorized_reversal_capability():
    async def run():
        gb = Grantbound()
        reversed_flag = False

        async def do_delete(_i, _c):
            nonlocal reversed_flag
            reversed_flag = True
            return {"deleted": True}

        gb.register(
            Capability(
                id="task.create",
                type="capability",
                version="1",
                sensitivity="personal",
                schema={"type": "object"},
                operation="create",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["Creates a task"],
                risk="medium",
                confirmation="none",
                idempotency="required",
                reversibility="reversible",
                reverse_capability="task.delete",
                handler=lambda _i, _c: {"taskId": "t1"},
            )
        )
        gb.register(
            Capability(
                id="task.delete",
                type="capability",
                version="1",
                sensitivity="personal",
                schema={"type": "object"},
                operation="delete",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["Deletes a task"],
                risk="high",
                confirmation="none",
                idempotency="required",
                reversibility="irreversible",
                handler=do_delete,
            )
        )
        gb.policy.allow(id="create", principal={"id": john.id}, operation="create", resource={"id": "task.create"}, priority=10)
        gb.policy.allow(id="delete", principal={"id": john.id}, operation="delete", resource={"id": "task.delete"}, priority=10)
        original = await gb.execute(subject=john, capability="task.create", input={}, idempotency_key="create-1", context={})
        undone = await gb.reverse(original.id, subject=john, idempotency_key="delete-1", context={})
        assert undone.status == "succeeded"
        assert reversed_flag is True

    asyncio.run(run())


def test_read_receipts_set_operation_and_omit_query_payload():
    async def run():
        gb = Grantbound()
        gb.register(make_notes(read_fn=lambda _r: [{"title": "Brief"}]))
        gb.policy.allow(id="john-read", principal={"id": john.id}, operation="read", resource={"id": "notes.john"}, priority=10)
        await gb.read(subject=john, resource="notes.john", query={"q": "secret-search"}, context={})
        receipt = gb.receipts.all()[0]
        assert receipt.operation == "read"
        assert receipt.status == "succeeded"
        assert "secret-search" not in json.dumps(receipt.to_dict())

    asyncio.run(run())


def test_denied_read_writes_receipt_then_throws():
    async def run():
        gb = Grantbound()
        gb.register(make_notes(read_fn=lambda _r: [{"title": "Brief"}]))
        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW"):
            await gb.read(subject=other, resource="notes.john", query={"q": "hidden"}, context={})
        receipt = gb.receipts.all()[0]
        assert receipt.status == "denied"
        assert receipt.operation == "read"
        assert receipt.capability == "notes.john"
        assert receipt.actor.id == other.id
        assert receipt.decision.reason_code == "NO_MATCHING_ALLOW"
        assert receipt.result_summary is None
        assert receipt.input_hash is None
        assert "hidden" not in json.dumps(receipt.to_dict())

    asyncio.run(run())


def test_unauthenticated_execute_records_denied_no_account_receipt():
    async def run():
        gb = Grantbound()
        gb.register(send_mail(lambda _i, _c: {"sent": True}, confirmation="none", idempotency="none"))
        guest = Subject(id=john.id, type=john.type, authenticated=False, attributes=dict(john.attributes))
        receipt = await gb.execute(subject=guest, capability="mail.send", input={"body": "secret-body"}, context={})
        assert receipt.status == "denied"
        assert receipt.operation == "execute"
        assert receipt.decision.reason_code == "NO_ACCOUNT"
        assert receipt.actor.to_dict() == ANONYMOUS_ACTOR
        assert receipt.result_summary is None
        assert "secret-body" not in json.dumps(receipt.to_dict())

    asyncio.run(run())


def test_denied_receipts_can_be_disabled_and_sampled():
    async def run():
        gb = Grantbound(write_denied_receipts=False)
        gb.register(make_notes(read_fn=lambda _r: []))
        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED"):
            await gb.read(subject=other, resource="notes.john", context={})
        assert len(gb.receipts.all()) == 0

        seen = 0

        def sample(ctx):
            nonlocal seen
            seen += 1
            return ctx.actor.id == john.id

        gb2 = Grantbound(write_denied_receipts=sample)
        gb2.register(send_mail(lambda _i, _c: {"sent": True}))
        await gb2.execute(subject=other, capability="mail.send", input={}, context={})
        await gb2.execute(subject=john, capability="mail.send", input={}, context={})
        assert seen == 2
        assert len(gb2.receipts.all()) == 1
        assert gb2.receipts.all()[0].actor.id == john.id

    asyncio.run(run())


def test_update_delete_and_move_are_first_class_operations():
    async def run():
        gb = Grantbound()
        deleted = []
        gb.register(
            define_capability(
                id="notes.update",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="update",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["Updates a note"],
                idempotency="none",
                reversibility="reversible",
                handler=lambda inp, _c: {"id": inp["id"], "updated": True, "body": "secret"},
            )
        )

        async def do_del(inp, _c):
            deleted.append(inp["id"])
            return {"id": inp["id"], "body": "gone"}

        gb.register(
            define_capability(
                id="notes.delete",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="delete",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["Deletes a note"],
                idempotency="none",
                reversibility="irreversible",
                handler=do_del,
            )
        )
        gb.register(
            define_capability(
                id="notes.move",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="move",
                input_schema={"type": "object", "required": ["id", "toType"], "properties": {"id": {"type": "string"}, "toType": {"type": "string"}}},
                output_schema={"type": "object"},
                side_effects=["Moves a note"],
                risk="medium",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda inp, _c: {"id": inp["id"], "toType": inp["toType"]},
            )
        )
        for pid, op, rid in [
            ("u", "update", "notes.update"),
            ("d", "delete", "notes.delete"),
            ("m", "move", "notes.move"),
            ("du", "discover", "notes.update"),
            ("dd", "discover", "notes.delete"),
            ("dm", "discover", "notes.move"),
        ]:
            gb.policy.allow(id=pid, principal={"id": john.id}, operation=op, resource={"id": rid}, priority=10)

        listed = await gb.discover(subject=john, context={})
        assert sorted(item.ref.id for item in listed) == ["notes.delete", "notes.move", "notes.update"]

        view = await gb.project(subject=john, context={})
        assert sorted(item.operation for item in view.capabilities) == ["delete", "move", "update"]
        delete_cap = next(c for c in view.capabilities if c.id == "notes.delete")
        assert delete_cap.risk == "high"
        assert delete_cap.confirmation == "explicit"

        updated = await gb.execute(subject=john, capability="notes.update", input={"id": "n1", "body": "secret"}, context={})
        assert updated.status == "succeeded"
        assert updated.operation == "update"
        assert [r.to_dict() for r in (updated.resource_refs or [])] == [{"id": "n1"}]
        assert updated.result_summary == {"id": "n1"}
        assert "secret" not in json.dumps(updated.to_dict())

        prepared_del = await gb.prepare(subject=john, capability="notes.delete", input={"id": "n1"}, context={})
        denied_del = await gb.execute(subject=john, capability="notes.delete", input={"id": "n1"}, context={})
        assert denied_del.status == "denied"
        assert denied_del.decision.reason_code == "CONFIRMATION_REQUIRED"
        deleted_receipt = await gb.execute(
            subject=john,
            capability="notes.delete",
            input={"id": "n1"},
            confirmation=Confirmation(input_hash=prepared_del.input_hash, confirmed_by=john.id),
            context={},
        )
        assert deleted_receipt.status == "succeeded"
        assert deleted_receipt.operation == "delete"
        assert deleted_receipt.result_summary is None
        assert deleted == ["n1"]

        moved = await gb.execute(subject=john, capability="notes.move", input={"id": "n1", "toType": "archive.notes"}, context={})
        assert moved.status == "succeeded"
        assert moved.operation == "move"
        assert [r.to_dict() for r in (moved.resource_refs or [])] == [{"id": "n1"}, {"id": "archive.notes"}]

        server = create_mcp_server(name="test", grantbound=gb, authenticate=lambda _r: john)
        initialized = await server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert initialized["result"]["_grantbound"]["operations"] == list(OPERATIONS)
        tools = await server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        move_tool = next(item for item in tools["result"]["tools"] if item["name"] == "notes.move")
        assert move_tool["_grantbound"]["operation"] == "move"

    asyncio.run(run())


def test_move_without_id_and_to_type_is_denied():
    async def run():
        gb = Grantbound()
        gb.register(
            define_capability(
                id="notes.move",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="move",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"ok": True},
            )
        )
        gb.policy.allow(id="m", principal={"id": john.id}, operation="move", resource={"id": "notes.move"}, priority=10)
        receipt = await gb.execute(subject=john, capability="notes.move", input={"id": "n1"}, context={})
        assert receipt.status == "denied"
        assert receipt.decision.reason_code == "INVALID_INPUT"

    asyncio.run(run())


def test_confirmation_hashes_are_hmac_when_host_key_configured():
    async def run():
        gb = Grantbound(confirmation_key="host-secret")
        gb.register(send_mail(lambda _i, _c: {"sent": True}, confirmation="explicit"))
        gb.policy.allow(id="mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        payload = {"to": ["a@example.com"], "body": "Hi"}
        prepared = await gb.prepare(subject=john, capability="mail.send", input=payload, context={})
        bound = canonical_confirmation_hash(
            {
                "capability": "mail.send",
                "operation": "execute",
                "input": payload,
                "policyVersion": gb.policy.version(),
                "subjectId": john.id,
                "requestId": prepared.request.request_id,
            },
            "host-secret",
        )
        assert prepared.input_hash == bound
        assert prepared.input_hash != canonical_input_hash(payload, "host-secret")
        denied = await gb.execute(
            subject=john,
            capability="mail.send",
            input=payload,
            idempotency_key="hmac-1",
            confirmation=Confirmation(input_hash=canonical_input_hash(payload), confirmed_by=john.id),
            context={},
        )
        assert denied.status == "denied"
        allowed = await gb.execute(
            subject=john,
            capability="mail.send",
            input=payload,
            idempotency_key="hmac-2",
            confirmation=Confirmation(input_hash=prepared.input_hash, confirmed_by=john.id),
            context={},
        )
        assert allowed.status == "succeeded"

    asyncio.run(run())


def test_strip_and_scrub_receipts_and_memory_sink():
    async def run():
        dec = Decision(request_id="req", effect="allow", reason_code="ALLOWED", matched_policies=[], obligations=[], policy_version="policy-1")
        rc1 = Receipt(
            id="r1",
            status="succeeded",
            actor=ActorRef(id=john.id, type="user"),
            capability="notes.delete",
            operation="delete",
            resource_refs=[ResourceRef(id="n1")],
            input_hash="abc",
            decision=dec,
            confirmation=Confirmation(input_hash="abc", confirmed_by=john.id),
            result_summary={"body": "private note"},
            created_at="2030-01-01T00:00:00.000Z",
        )
        rc2 = Receipt(
            id="r2",
            status="succeeded",
            actor=ActorRef(id=john.id, type="user"),
            capability="mail.send",
            operation="execute",
            resource_refs=[ResourceRef(id="mail.send")],
            input_hash="abc",
            decision=dec,
            result_summary={"sent": True},
            created_at="2030-01-01T00:00:00.000Z",
        )
        stripped = strip_receipt_content(rc1)
        assert stripped.result_summary is None
        assert stripped.confirmation is None
        assert stripped.input_hash is None
        assert stripped.id == "r1"
        assert stripped.operation == "delete"

        scrubbed = scrub_receipts_for_resource([rc1, rc2], "n1")
        assert scrubbed[0].result_summary is None
        assert scrubbed[1].result_summary == {"sent": True}

        sink = MemoryReceiptSink()
        await sink.append(
            Receipt(
                id="r1",
                status="succeeded",
                actor=ActorRef(id=john.id, type="user"),
                capability="health.record",
                operation="read",
                resource_refs=[ResourceRef(id="health.record")],
                input_hash="h",
                decision=dec,
                result_summary={"notes": "sensitive"},
                created_at="2030-01-01T00:00:00.000Z",
            )
        )
        sink.scrub_for_resource("health.record")
        assert sink.all()[0].result_summary is None
        assert sink.all()[0].status == "succeeded"

    asyncio.run(run())


def test_unauthenticated_victim_id_and_capability_operation_binding_and_hashes_match():
    async def run():
        gb = Grantbound()
        gb.register(send_mail(lambda _i, _c: {"sent": True}, confirmation="none", idempotency="none"))
        victim = subject("user:victim", {}, False)
        receipt = await gb.execute(subject=victim, capability="mail.send", input={"id": "row-1"}, context={})
        assert receipt.status == "denied"
        assert receipt.decision.reason_code == "NO_ACCOUNT"
        assert receipt.actor.to_dict() == ANONYMOUS_ACTOR
        assert "user:victim" not in json.dumps(receipt.to_dict())

        gb2 = Grantbound()
        payload = {"id": "row-1"}
        gb2.register(
            define_capability(
                id="log.archive",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="high",
                confirmation="explicit",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"archived": True},
            )
        )
        gb2.register(
            define_capability(
                id="log.delete",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="delete",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"deleted": True},
            )
        )
        gb2.policy.allow(id="a", principal={"id": john.id}, operation="execute", resource={"id": "log.archive"}, priority=10)
        gb2.policy.allow(id="d", principal={"id": john.id}, operation="delete", resource={"id": "log.delete"}, priority=10)
        archived = await gb2.prepare(subject=john, capability="log.archive", input=payload, context={})
        reused = await gb2.execute(
            subject=john,
            capability="log.delete",
            input=payload,
            confirmation=Confirmation(input_hash=archived.input_hash, confirmed_by=john.id),
            context={},
        )
        assert reused.status == "denied"
        assert reused.decision.reason_code == "CONFIRMATION_REQUIRED"
        allowed = await gb2.execute(
            subject=john,
            capability="log.archive",
            input=payload,
            confirmation=Confirmation(input_hash=archived.input_hash, confirmed_by=john.id),
            context={},
        )
        assert allowed.status == "succeeded"

        assert hashes_match("abc", "abc") is True
        assert hashes_match("abc", "abd") is False
        assert hashes_match("abc", "ab") is False

    asyncio.run(run())


def test_denied_receipt_write_failures_do_not_replace_gb_not_authorized(caplog):
    async def run():
        class FailingSink:
            async def append(self, _r):
                raise RuntimeError("fk_violation")

            def all(self):
                return []

        gb = Grantbound(FailingSink())
        gb.register(make_notes(read_fn=lambda _r: [{"title": "Brief"}]))
        with caplog.at_level(logging.ERROR, logger="grantbound"):
            with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED:NO_ACCOUNT"):
                await gb.read(subject=subject("user:victim", {}, False), resource="notes.john", context={})
        assert any("Grantbound denied-receipt write failed" in rec.message and "fk_violation" in rec.message for rec in caplog.records)

    asyncio.run(run())


def test_scrub_for_resource_also_scrubs_cached_idempotent_receipts_and_pick_ids_and_delete_defaults():
    async def run():
        gb = Grantbound()
        gb.register(send_mail(lambda _i, _c: {"sent": True, "body": "secret-mail"}, confirmation="none", idempotency="supported"))
        gb.policy.allow(id="mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        first = await gb.execute(
            subject=john,
            capability="mail.send",
            input={"to": ["a@example.com"], "body": "secret-mail"},
            idempotency_key="same-key",
            context={},
        )
        assert first.input_hash
        gb.scrub_for_resource("mail.send")
        replay = await gb.execute(
            subject=john,
            capability="mail.send",
            input={"to": ["a@example.com"], "body": "secret-mail"},
            idempotency_key="same-key",
            context={},
        )
        assert replay.id == first.id
        assert replay.input_hash is None
        assert replay.result_summary is None
        assert "secret-mail" not in json.dumps(replay.to_dict())

        summary = pick_ids_and_counts({"ids": [{"id": "x", "note": "private"}], "count": 1})
        assert summary == {"count": 1}
        assert "private" not in json.dumps(summary)
        assert '"x"' not in json.dumps(summary)

        # Delete high-risk explicit confirmation defaults apply on direct register
        gb2 = Grantbound()
        gb2.register(
            Capability(
                id="notes.purge",
                type="capability",
                version="1.0",
                sensitivity="personal",
                schema={"type": "object"},
                operation="delete",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"ok": True},
            )
        )
        gb2.policy.allow(id="p", principal={"id": john.id}, operation="delete", resource={"id": "notes.purge"}, priority=10)
        gb2.policy.allow(id="d", principal={"id": john.id}, operation="discover", resource={"id": "notes.purge"}, priority=10)
        view = await gb2.project(subject=john, context={})
        cap = next(c for c in view.capabilities if c.id == "notes.purge")
        assert cap.risk == "high"
        assert cap.confirmation == "explicit"

    asyncio.run(run())


def test_guest_denials_use_no_account_and_public_guest_allow_works():
    async def run():
        gb = Grantbound()
        gb.register(Resource(id="notes.private", type="data", version="1.0", sensitivity="personal", owner=john.id, schema={"type": "object"}, read=lambda _r: [{"title": "private"}]))
        gb.register(Resource(id="notes.public", type="data", version="1.0", sensitivity="public", owner=john.id, schema={"type": "object"}, read=lambda _r: [{"title": "public"}]))
        gb.register(send_mail(lambda _i, _c: {"sent": True}, confirmation="none", idempotency="none"))
        gb.register(
            define_capability(
                id="ping.public",
                version="1.0",
                sensitivity="public",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"ok": True},
            )
        )
        gb.policy.allow(id="public-read", principal={"any": True}, operation="read", resource={"id": "notes.public"}, priority=10)
        gb.policy.allow(id="public-discover", principal={"any": True}, operation="discover", resource={"id": "notes.public"}, priority=10)
        gb.policy.allow(id="public-exec", principal={"any": True}, operation="execute", resource={"id": "ping.public"}, priority=10)
        guest = subject("user:guest", {}, False)

        assert (await gb.authorize(subject=guest, operation="discover", resource={"id": "notes.private"}, context={})).reason_code == "NO_ACCOUNT"
        assert (await gb.authorize(subject=other, operation="discover", resource={"id": "notes.private"}, context={})).reason_code == "NO_MATCHING_ALLOW"
        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED:NO_ACCOUNT"):
            await gb.subscribe(subject=guest, resource="notes.private", events=["changed"], context={})
        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW"):
            await gb.subscribe(subject=other, resource="notes.private", events=["changed"], context={})
        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED:NO_ACCOUNT"):
            await gb.read(subject=guest, resource="notes.private", context={})
        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW"):
            await gb.read(subject=other, resource="notes.private", context={})

        public_read = await gb.read(subject=guest, resource="notes.public", context={})
        assert public_read.items == [{"title": "public"}]
        listed = await gb.discover(subject=guest, context={})
        assert [item.ref.id for item in listed] == ["notes.public"]

        guest_exec = await gb.execute(subject=guest, capability="mail.send", input={}, context={})
        assert guest_exec.status == "denied"
        assert guest_exec.decision.reason_code == "NO_ACCOUNT"
        signed_in_exec = await gb.execute(subject=other, capability="mail.send", input={}, context={})
        assert signed_in_exec.status == "denied"
        assert signed_in_exec.decision.reason_code == "NO_MATCHING_ALLOW"
        public_exec = await gb.execute(subject=guest, capability="ping.public", input={}, context={})
        assert public_exec.status == "succeeded"

    asyncio.run(run())
