"""Composable Grantbound runtime components: CapabilityRegistry, PolicyEngine, Projector, Executor."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
import inspect
from typing import Any, Union

from .runtime import (
    AuthorizationRequest,
    AuthorizedView,
    Capability,
    Confirmation,
    Decision,
    ExecutionRequest,
    Grantbound,
    JsonSchema,
    Policy,
    PolicyStore,
    PreparedActionResult,
    Receipt,
    RequestContext,
    Resource,
    ResourceRef,
    Scope,
    Subject,
)

FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})


def _redact_fields(value: Any, paths: Sequence[str]) -> Any:
    if not paths or value is None:
        return value
    if isinstance(value, list):
        return [_redact_fields(item, paths) for item in value]
    if not isinstance(value, dict):
        return value
    output = dict(value)
    for path in paths:
        dot_index = path.find(".")
        if dot_index == -1:
            if path not in FORBIDDEN_KEYS and path in output:
                del output[path]
        else:
            head = path[:dot_index]
            rest = path[dot_index + 1 :]
            if head and head not in FORBIDDEN_KEYS and head in output:
                output[head] = _redact_fields(output[head], [rest])
    return output


def _validate_shape(value: Any, schema: JsonSchema, path: str = "$") -> list[str]:
    errors: list[str] = []
    if schema.get("type") == "object" and not isinstance(value, dict):
        return [f"{path}: expected object"]
    required = schema.get("required")
    if isinstance(required, list) and isinstance(value, dict):
        for key in required:
            if key not in value:
                errors.append(f"{path}.{key}: required")
    return errors


class CapabilityRegistry:
    def __init__(self, grantbound: Grantbound | None = None) -> None:
        self._grantbound = grantbound
        self._resources: dict[str, Resource] = {}

    def register(self, resource: Resource) -> None:
        self._resources[resource.id] = resource
        if self._grantbound is not None:
            self._grantbound.register(resource)

    def get(self, resource_id: str, version: str | None = None) -> Resource | None:
        res = self._grantbound.get_resource(resource_id) if self._grantbound is not None else self._resources.get(resource_id)
        if res is None or (version is not None and res.version != version):
            return None
        return res

    def list(self) -> list[Resource]:
        if self._grantbound is not None:
            return self._grantbound.list_resources()
        return list(self._resources.values())

    def get_version(self, resource_id: str) -> str | None:
        res = self.get(resource_id)
        return res.version if res is not None else None

    def ref(self, resource_id: str) -> ResourceRef:
        res = self.get(resource_id)
        return ResourceRef(id=resource_id, version=res.version if res is not None else None)

    def list_discoverable(
        self,
        *,
        subject: Subject | None = None,
        context: RequestContext | None = None,
    ) -> list[Resource]:
        all_resources = self.list()
        if subject is None:
            return [] if self._grantbound is not None else all_resources
        if self._grantbound is None:
            return []
        ctx = dict(context or {})
        return [res for res in all_resources if self._grantbound.is_discoverable_sync(res, subject, ctx)]

    def validate(self, resource_id: str, input_value: Any) -> list[str]:
        res = self.get(resource_id)
        if res is None:
            return ["RESOURCE_NOT_FOUND"]
        return _validate_shape(input_value, res.schema)


class PolicyEngine:
    def __init__(self, store: PolicyStore | None = None) -> None:
        self._store = store if store is not None else PolicyStore()

    def allow(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        self._store.allow(policy, **kwargs)

    def deny(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        self._store.deny(policy, **kwargs)

    def authorize(
        self,
        request: AuthorizationRequest,
        evaluator: Callable[[AuthorizationRequest], Union[Decision, Awaitable[Decision]]],
    ) -> Union[Decision, Awaitable[Decision]]:
        return evaluator(request)

    def policy_version(self) -> str:
        return self._store.version()

    def matching(self, request: AuthorizationRequest) -> list[Policy]:
        return self._store.matching(request)

    def explain(
        self,
        request: AuthorizationRequest,
        evaluator: Callable[[AuthorizationRequest], Union[Decision, Awaitable[Decision]]],
    ) -> Union[dict[str, Any], Awaitable[dict[str, Any]]]:
        decision = evaluator(request)
        if inspect.isawaitable(decision):

            async def _resolve() -> dict[str, Any]:
                val = await decision
                return {"decision": val, "matchedPolicies": self.matching(request)}

            return _resolve()
        return {"decision": decision, "matchedPolicies": self.matching(request)}

    def invalidate(self, _cache_key: str | None = None) -> None:
        return None


class Projector:
    def __init__(self, grantbound: Grantbound) -> None:
        self._grantbound = grantbound

    async def project(
        self,
        *,
        subject: Subject,
        context: RequestContext | None = None,
        goal: str | None = None,
    ) -> AuthorizedView:
        return await self._grantbound.project(subject=subject, goal=goal, context=context or {})

    def build_action_schema(self, cap: Capability) -> dict[str, Any]:
        return {
            "id": cap.id,
            "operation": cap.operation,
            "inputSchema": cap.input_schema,
            "outputSchema": cap.output_schema,
            "risk": cap.risk,
            "sideEffects": list(cap.side_effects),
            "confirmation": cap.confirmation,
            "reversibility": cap.reversibility,
        }

    def redact(self, data: Any, decision: Decision) -> Any:
        fields = [f for ob in decision.obligations if ob.get("type") == "redact" for f in ob.get("fields", [])]
        return _redact_fields(data, fields)


class Executor:
    def __init__(self, grantbound: Grantbound) -> None:
        self._grantbound = grantbound

    async def prepare(
        self,
        *,
        subject: Subject,
        capability: str,
        input: Any,
        context: RequestContext | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
    ) -> PreparedActionResult:
        return await self._grantbound.prepare(
            subject=subject,
            capability=capability,
            input=input,
            scope=scope,
            purpose=purpose,
            context=context or {},
        )

    async def execute(self, request: ExecutionRequest | Mapping[str, Any] | None = None, **kwargs: Any) -> Receipt:
        return await self._grantbound.execute(request, **kwargs)

    async def execute_prepared(
        self,
        prepared: PreparedActionResult,
        confirmation: Confirmation | Mapping[str, Any] | None = None,
    ) -> Receipt:
        return await self._grantbound.execute(prepared.request, confirmation=confirmation)


@dataclass
class GrantboundComponents:
    registry: CapabilityRegistry
    policy: PolicyEngine
    projector: Projector
    executor: Executor


def create_components(grantbound: Grantbound) -> GrantboundComponents:
    return GrantboundComponents(
        registry=CapabilityRegistry(grantbound),
        policy=PolicyEngine(grantbound.policy),
        projector=Projector(grantbound),
        executor=Executor(grantbound),
    )
