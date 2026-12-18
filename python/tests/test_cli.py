"""Port of test/cli.test.ts — Grantbound CLI commands, confirmation, denial, and usage."""

from __future__ import annotations

import asyncio

from grantbound import Grantbound, Subject, define_capability, run_grantbound_cli

john = Subject(
    id="user:john",
    type="user",
    authenticated=True,
    attributes={"role": "owner"},
)


def test_cli_lists_authorized_tools_for_subject():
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
        gb.policy.allow(id="john-tool", principal={"id": john.id}, operation="execute", resource={"id": "notes.summarize"}, priority=10)
        output: list[str] = []
        result = await run_grantbound_cli(
            grantbound=gb,
            argv=["--subject", john.id, "tools", "list"],
            write=output.append,
        )
        assert result.exit_code == 0
        assert "notes.summarize" in "".join(output)

    asyncio.run(run())


def test_cli_denies_unauthorized_tool_call():
    async def run():
        gb = Grantbound()
        gb.register(
            define_capability(
                id="workspace.addResource",
                version="1.0",
                sensitivity="confidential",
                schema={"type": "object"},
                operation="create",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="medium",
                confirmation="none",
                idempotency="none",
                reversibility="reversible",
                handler=lambda _i, _c: {"created": True},
            )
        )
        output: list[str] = []
        result = await run_grantbound_cli(
            grantbound=gb,
            argv=["--subject", john.id, "tools", "call", "workspace.addResource", "--args", "{}"],
            write=output.append,
        )
        assert result.exit_code == 1
        assert "NO_MATCHING_ALLOW" in "".join(output)

    asyncio.run(run())


def test_cli_confirms_and_executes_allowed_tool():
    async def run():
        gb = Grantbound()
        gb.register(
            define_capability(
                id="mail.send",
                version="1.0",
                sensitivity="confidential",
                schema={"type": "object"},
                operation="execute",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["external_message"],
                risk="high",
                confirmation="explicit",
                idempotency="required",
                reversibility="irreversible",
                handler=lambda _i, _c: {"sent": True},
            )
        )
        gb.policy.allow(id="john-mail", principal={"id": john.id}, operation="execute", resource={"id": "mail.send"}, priority=10)
        denied = await run_grantbound_cli(
            grantbound=gb,
            argv=["--subject", john.id, "tools", "call", "mail.send", "--args", '{"body":"Hi"}'],
            write=lambda _t: None,
        )
        assert denied.exit_code == 1

        allowed = await run_grantbound_cli(
            grantbound=gb,
            argv=[
                "--subject",
                john.id,
                "tools",
                "call",
                "mail.send",
                "--args",
                '{"body":"Hi"}',
                "--confirm",
                "--idempotency-key",
                "mail-1",
            ],
            write=lambda _t: None,
        )
        assert allowed.exit_code == 0

    asyncio.run(run())


def test_cli_prints_usage_for_unknown_commands():
    async def run():
        output: list[str] = []
        result = await run_grantbound_cli(
            grantbound=Grantbound(),
            argv=["not-a-command"],
            write=output.append,
        )
        assert result.exit_code == 2
        assert "Usage: grantbound" in "".join(output)

    asyncio.run(run())
