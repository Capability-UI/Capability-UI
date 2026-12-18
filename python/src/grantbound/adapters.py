"""Adapter contracts and in-memory resource registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from .runtime import ExecutionContext, JsonSchema, Resource


@dataclass
class ExternalAgentResource(Resource):
    type: Literal["agent"] = "agent"  # type: ignore[assignment]
    endpoint: str = ""
    input_schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    output_schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    supported_tasks: list[str] = field(default_factory=list)


@runtime_checkable
class AgentRuntimeAdapter(Protocol):
    async def invoke(self, agent: ExternalAgentResource, input_value: Any, context: ExecutionContext) -> Any: ...


@dataclass
class AgentAction:
    capability: str
    input: Any
    kind: Literal["action"] = "action"


@runtime_checkable
class ResourceRegistry(Protocol):
    def register(self, resource: Resource) -> None: ...
    def get(self, resource_id: str) -> Resource | None: ...
    def list(self) -> list[Resource]: ...


@dataclass
class RuntimeAdapters:
    identity: Any = None
    policy: Any = None
    capabilities: list[Any] | None = None


class MemoryResourceRegistry:
    def __init__(self) -> None:
        self._resources: dict[str, Resource] = {}

    def register(self, resource: Resource) -> None:
        self._resources[resource.id] = resource

    def get(self, resource_id: str) -> Resource | None:
        return self._resources.get(resource_id)

    def list(self) -> list[Resource]:
        return list(self._resources.values())


def memory_registry() -> MemoryResourceRegistry:
    return MemoryResourceRegistry()
