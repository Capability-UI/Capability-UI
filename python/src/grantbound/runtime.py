"""Grantbound core runtime: deny-by-default authorization, projection, confirmation, delegation, receipts, and MCP server."""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import inspect
import json
import logging
import math
import re
import secrets
from typing import TYPE_CHECKING, Any, Literal, Protocol, TypedDict, Union, runtime_checkable
import uuid

if TYPE_CHECKING:
    from .persistence import GrantboundPersistence

logger = logging.getLogger("grantbound")

OPERATIONS: tuple[str, ...] = (
    "discover",
    "inspect",
    "read",
    "create",
    "update",
    "delete",
    "move",
    "execute",
    "share",
    "delegate",
)

Operation = Literal[
    "discover",
    "inspect",
    "read",
    "create",
    "update",
    "delete",
    "move",
    "execute",
    "share",
    "delegate",
]
ResourceType = Literal["data", "capability", "workflow", "view", "agent"]
Sensitivity = Literal["public", "personal", "confidential", "restricted"]
Risk = Literal["low", "medium", "high", "critical"]
Effect = Literal["allow", "deny"]
PolicyEffect = Literal["allow", "deny", "escalate"]
Visibility = Literal["hidden", "listed", "inspectable", "readable", "usable"]
ConfirmationMode = Literal["none", "preview", "explicit", "human_review"]
IdempotencyMode = Literal["none", "supported", "required"]
ReversibilityMode = Literal["reversible", "partially_reversible", "irreversible"]
SubjectType = Literal["user", "agent", "service", "group"]
ActorType = Literal["user", "agent", "service", "group", "anonymous"]
ReceiptStatus = Literal["succeeded", "failed", "denied", "pending"]
JsonSchema = dict[str, Any]
Scope = dict[str, Any]
RequestContext = dict[str, Any]
Clock = Callable[[], datetime]
NonceProvider = Callable[[], str]


class _UndefinedType:
    """Sentinel matching JavaScript `undefined` for canonical hashing parity."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNDEFINED"


UNDEFINED = _UndefinedType()


class BigIntValue:
    """Wrapper representing a JS BigInt for cross-language canonical hashing parity."""

    __slots__ = ("value",)

    def __init__(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("BigIntValue requires an int")
        self.value = value

    def __repr__(self) -> str:
        return f"BigIntValue({self.value})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, BigIntValue) and self.value == other.value


class AbortSignal:
    """Lightweight AbortSignal equivalent for handler cancellation and WebMCP bridge."""

    def __init__(self) -> None:
        self._aborted = False
        self._reason: Any = None
        self._listeners: list[Callable[[], None]] = []

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def reason(self) -> Any:
        return self._reason

    def add_event_listener(self, event: str, callback: Callable[[], None]) -> None:
        if event != "abort":
            return
        if self._aborted:
            callback()
        else:
            self._listeners.append(callback)

    def remove_event_listener(self, event: str, callback: Callable[[], None]) -> None:
        if event == "abort" and callback in self._listeners:
            self._listeners.remove(callback)

    def _trigger(self, reason: Any = None) -> None:
        if self._aborted:
            return
        self._aborted = True
        self._reason = reason
        listeners = list(self._listeners)
        self._listeners.clear()
        for listener in listeners:
            listener()


class AbortController:
    """Lightweight AbortController matching standard AbortController semantics."""

    def __init__(self) -> None:
        self.signal = AbortSignal()

    def abort(self, reason: Any = None) -> None:
        self.signal._trigger(reason)


class _AwaitableVoid:
    """Allows methods like revoke_grant() to apply memory updates synchronously while remaining awaitable."""

    __slots__ = ("_awaitable",)

    def __init__(self, awaitable: Awaitable[None] | None = None) -> None:
        self._awaitable = awaitable

    def __await__(self):
        if self._awaitable is not None:
            return self._awaitable.__await__()

        async def _noop() -> None:
            return None

        return _noop().__await__()


async def maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_iso_ms(dt: datetime) -> str:
    """Format a datetime identically to JS `Date.prototype.toISOString()` (`YYYY-MM-DDTHH:MM:SS.sssZ`)."""
    utc = _as_utc(dt)
    ms = utc.microsecond // 1000
    return f"{utc.strftime('%Y-%m-%dT%H:%M:%S')}.{ms:03d}Z"


def dt_to_epoch_ms(dt: datetime) -> int:
    utc = _as_utc(dt)
    return int(utc.timestamp() * 1000)


def epoch_ms_to_dt(ms: int | float) -> datetime:
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)


def parse_timestamp_ms(value: Any) -> float:
    """Parse an ISO-8601 timestamp string or datetime into epoch milliseconds, or NaN if invalid."""
    if isinstance(value, datetime):
        return float(dt_to_epoch_ms(value))
    if not isinstance(value, str) or not value.strip():
        return math.nan
    s = value.strip()
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return math.nan
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return float(dt_to_epoch_ms(dt))


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_int_strict(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value) and value.is_integer()
    return False


def _strip_none(mapping: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in mapping.items() if v is not None}


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


# ---------------------------------------------------------------------------
# Core Data Models
# ---------------------------------------------------------------------------

ANONYMOUS_ACTOR: dict[str, str] = {"id": "anonymous", "type": "anonymous"}


@dataclass
class ActorRef:
    id: str
    type: ActorType

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "type": self.type}

    @classmethod
    def from_dict(cls, data: ActorRef | Mapping[str, Any]) -> ActorRef:
        if isinstance(data, cls):
            return cls(id=data.id, type=data.type)
        return cls(id=str(data["id"]), type=data["type"])


@dataclass
class ResourceRef:
    id: str
    version: str | None = None
    ids: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id}
        if self.version is not None:
            out["version"] = self.version
        if self.ids is not None:
            out["ids"] = list(self.ids)
        return out

    @classmethod
    def from_dict(cls, data: ResourceRef | Mapping[str, Any]) -> ResourceRef:
        if isinstance(data, cls):
            return cls(id=data.id, version=data.version, ids=list(data.ids) if data.ids is not None else None)
        raw_ids = data.get("ids")
        return cls(
            id=str(data.get("id", "")),
            version=data.get("version"),
            ids=list(raw_ids) if isinstance(raw_ids, list) else None,
        )


@dataclass
class Subject:
    id: str
    type: SubjectType
    authenticated: bool = True
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "authenticated": self.authenticated,
            "attributes": dict(self.attributes),
        }

    @classmethod
    def from_dict(cls, data: Subject | Mapping[str, Any]) -> Subject:
        if isinstance(data, cls):
            return cls(
                id=data.id,
                type=data.type,
                authenticated=data.authenticated,
                attributes=dict(data.attributes),
            )
        attrs = data.get("attributes")
        return cls(
            id=str(data["id"]),
            type=data["type"],
            authenticated=bool(data.get("authenticated", True)),
            attributes=dict(attrs) if isinstance(attrs, Mapping) else {},
        )


@dataclass
class TimeWindow:
    starts_at: str | None = None
    ends_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.starts_at is not None:
            out["startsAt"] = self.starts_at
        if self.ends_at is not None:
            out["endsAt"] = self.ends_at
        return out

    @classmethod
    def from_dict(cls, data: TimeWindow | Mapping[str, Any]) -> TimeWindow:
        if isinstance(data, cls):
            return cls(starts_at=data.starts_at, ends_at=data.ends_at)
        return cls(
            starts_at=data.get("startsAt", data.get("starts_at")),
            ends_at=data.get("endsAt", data.get("ends_at")),
        )


@dataclass
class UiHints:
    label: str | None = None
    group: str | None = None
    preview_format: Literal["diff", "command", "markdown", "table", "json"] | None = None
    destructive: bool | None = None
    masked_fields: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "label": self.label,
                "group": self.group,
                "previewFormat": self.preview_format,
                "destructive": self.destructive,
                "maskedFields": list(self.masked_fields) if self.masked_fields is not None else None,
            }
        )

    @classmethod
    def from_dict(cls, data: UiHints | Mapping[str, Any]) -> UiHints:
        if isinstance(data, cls):
            return cls(
                label=data.label,
                group=data.group,
                preview_format=data.preview_format,
                destructive=data.destructive,
                masked_fields=list(data.masked_fields) if data.masked_fields is not None else None,
            )
        masked = data.get("maskedFields", data.get("masked_fields"))
        return cls(
            label=data.get("label"),
            group=data.get("group"),
            preview_format=data.get("previewFormat", data.get("preview_format")),
            destructive=data.get("destructive"),
            masked_fields=list(masked) if isinstance(masked, list) else None,
        )


@dataclass
class ProgressChunk:
    stream: Literal["stdout", "stderr", "status"] | None = None
    text: str | None = None
    percent: float | None = None
    data: Any = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "stream": self.stream,
                "text": self.text,
                "percent": self.percent,
                "data": self.data,
            }
        )


@dataclass
class ViewInvalidationEvent:
    type: Literal["policy_changed", "grant_revoked", "grant_added", "resource_changed"]
    policy_version: str
    at: str
    resource_id: str | None = None
    grant_id: str | None = None
    subject_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "type": self.type,
                "policyVersion": self.policy_version,
                "resourceId": self.resource_id,
                "grantId": self.grant_id,
                "subjectId": self.subject_id,
                "at": self.at,
            }
        )


DeclarativeCondition = dict[str, Any]
Condition = Union[Callable[["AuthorizationRequest"], bool], DeclarativeCondition]
PrincipalSelector = dict[str, Any]
Obligation = dict[str, Any]


@dataclass
class Resource:
    id: str
    type: ResourceType = "data"
    version: str = "1.0"
    sensitivity: Sensitivity = "confidential"
    schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    description: str | None = None
    owner: str | None = None
    metadata: dict[str, Any] | None = None
    provenance_tags: list[str] | None = None
    read: Callable[[dict[str, Any]], Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "id": self.id,
                "type": self.type,
                "version": self.version,
                "sensitivity": self.sensitivity,
                "description": self.description,
                "schema": self.schema,
                "owner": self.owner,
                "metadata": self.metadata,
                "provenanceTags": self.provenance_tags,
            }
        )


@dataclass
class Capability(Resource):
    operation: Operation = "execute"
    input_schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    output_schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    side_effects: list[str] = field(default_factory=list)
    risk: Risk = None  # type: ignore[assignment]
    confirmation: ConfirmationMode = None  # type: ignore[assignment]
    idempotency: IdempotencyMode = "none"
    reversibility: ReversibilityMode = "irreversible"
    reverse_capability: str | None = None
    ui_hints: UiHints | None = None
    handler: Callable[[Any, "ExecutionContext"], Any] | None = None

    def __post_init__(self) -> None:
        is_delete = self.operation == "delete"
        if self.risk is None:
            self.risk = "high" if is_delete else "medium"
        if self.confirmation is None:
            self.confirmation = "explicit" if is_delete else "none"


@dataclass
class Policy:
    id: str
    effect: PolicyEffect
    principal: PrincipalSelector
    operation: Operation | list[Operation]
    resource: ResourceRef
    priority: int
    scope: Scope | None = None
    conditions: list[Condition] | None = None
    obligations: list[Obligation] | None = None
    expires_at: str | None = None
    valid_during: TimeWindow | None = None
    version: str | None = None
    system: bool | None = None

    @classmethod
    def from_input(cls, data: Policy | Mapping[str, Any], *, effect: PolicyEffect | None = None) -> Policy:
        if isinstance(data, cls):
            return cls(
                id=data.id,
                effect=effect if effect is not None else data.effect,
                principal=dict(data.principal),
                operation=list(data.operation) if isinstance(data.operation, list) else data.operation,
                resource=ResourceRef.from_dict(data.resource),
                priority=data.priority,
                scope=copy.deepcopy(data.scope) if data.scope is not None else None,
                conditions=list(data.conditions) if data.conditions is not None else None,
                obligations=copy.deepcopy(data.obligations) if data.obligations is not None else None,
                expires_at=data.expires_at,
                valid_during=TimeWindow.from_dict(data.valid_during) if data.valid_during is not None else None,
                version=data.version,
                system=data.system,
            )
        raw_res = data["resource"]
        res_ref = ResourceRef.from_dict(raw_res) if not isinstance(raw_res, Resource) else ResourceRef(id=raw_res.id, version=raw_res.version)
        raw_vd = data.get("validDuring", data.get("valid_during"))
        vd = TimeWindow.from_dict(raw_vd) if raw_vd is not None else None
        raw_ops = data["operation"]
        ops = list(raw_ops) if isinstance(raw_ops, (list, tuple)) else raw_ops
        return cls(
            id=str(data["id"]),
            effect=effect if effect is not None else data["effect"],
            principal=dict(data["principal"]),
            operation=ops,
            resource=res_ref,
            priority=int(data["priority"]),
            scope=copy.deepcopy(data["scope"]) if data.get("scope") is not None else None,
            conditions=list(data["conditions"]) if data.get("conditions") is not None else None,
            obligations=copy.deepcopy(data["obligations"]) if data.get("obligations") is not None else None,
            expires_at=data.get("expiresAt", data.get("expires_at")),
            valid_during=vd,
            version=data.get("version"),
            system=data.get("system"),
        )


@dataclass
class AuthorizationRequest:
    subject: Subject
    operation: Operation
    resource: ResourceRef
    context: RequestContext = field(default_factory=dict)
    request_id: str | None = None
    scope: Scope | None = None
    proposed_input: Any = None
    purpose: str | None = None

    @classmethod
    def from_input(cls, data: AuthorizationRequest | Mapping[str, Any]) -> AuthorizationRequest:
        if isinstance(data, cls):
            return data
        raw_res = data["resource"]
        res_ref = ResourceRef(id=raw_res.id, version=raw_res.version) if isinstance(raw_res, Resource) else ResourceRef.from_dict(raw_res)
        return cls(
            request_id=data.get("requestId", data.get("request_id")),
            subject=Subject.from_dict(data["subject"]),
            operation=data["operation"],
            resource=res_ref,
            scope=data.get("scope"),
            proposed_input=data.get("proposedInput", data.get("proposed_input")),
            purpose=data.get("purpose"),
            context=dict(data.get("context") or {}),
        )


@dataclass
class FieldPermission:
    path: str
    readable: bool
    writable: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none({"path": self.path, "readable": self.readable, "writable": self.writable})

    @classmethod
    def from_dict(cls, data: FieldPermission | Mapping[str, Any]) -> FieldPermission:
        if isinstance(data, cls):
            return cls(path=data.path, readable=data.readable, writable=data.writable)
        return cls(path=str(data["path"]), readable=bool(data["readable"]), writable=data.get("writable"))


@dataclass
class Decision:
    request_id: str
    effect: Effect
    reason_code: str
    matched_policies: list[str]
    obligations: list[Obligation]
    policy_version: str
    expires_at: str | None = None
    field_filter: list[FieldPermission] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "requestId": self.request_id,
            "effect": self.effect,
            "reasonCode": self.reason_code,
            "matchedPolicies": list(self.matched_policies),
            "obligations": copy.deepcopy(self.obligations),
            "policyVersion": self.policy_version,
        }
        if self.expires_at is not None:
            out["expiresAt"] = self.expires_at
        if self.field_filter is not None:
            out["fieldFilter"] = [f.to_dict() for f in self.field_filter]
        return out

    @classmethod
    def from_dict(cls, data: Decision | Mapping[str, Any]) -> Decision:
        if isinstance(data, cls):
            return cls(
                request_id=data.request_id,
                effect=data.effect,
                reason_code=data.reason_code,
                matched_policies=list(data.matched_policies),
                obligations=copy.deepcopy(data.obligations),
                policy_version=data.policy_version,
                expires_at=data.expires_at,
                field_filter=list(data.field_filter) if data.field_filter is not None else None,
            )
        ff_raw = data.get("fieldFilter", data.get("field_filter"))
        ff = [FieldPermission.from_dict(x) for x in ff_raw] if isinstance(ff_raw, list) else None
        return cls(
            request_id=str(data.get("requestId", data.get("request_id", ""))),
            effect=data["effect"],
            reason_code=str(data.get("reasonCode", data.get("reason_code", ""))),
            matched_policies=list(data.get("matchedPolicies", data.get("matched_policies", []))),
            obligations=copy.deepcopy(list(data.get("obligations", []))),
            policy_version=str(data.get("policyVersion", data.get("policy_version", ""))),
            expires_at=data.get("expiresAt", data.get("expires_at")),
            field_filter=ff,
        )


@dataclass
class AuthorizedCapability:
    id: str
    operation: Operation
    input_schema: JsonSchema
    output_schema: JsonSchema
    risk: Risk
    side_effects: list[str]
    confirmation: ConfirmationMode
    obligations: list[Obligation]
    description: str | None = None
    reversibility: ReversibilityMode | None = None
    ui_hints: UiHints | None = None
    action_token: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "id": self.id,
                "operation": self.operation,
                "description": self.description,
                "inputSchema": self.input_schema,
                "outputSchema": self.output_schema,
                "risk": self.risk,
                "sideEffects": list(self.side_effects),
                "confirmation": self.confirmation,
                "reversibility": self.reversibility,
                "uiHints": self.ui_hints.to_dict() if self.ui_hints is not None else None,
                "obligations": copy.deepcopy(self.obligations),
                "actionToken": self.action_token,
            }
        )


@dataclass
class AuthorizedResource:
    ref: ResourceRef
    visibility: Visibility
    capabilities: list[AuthorizedCapability] = field(default_factory=list)
    type: ResourceType | None = None
    sensitivity: Sensitivity | None = None
    description: str | None = None
    schema: JsonSchema | None = None
    data: Any = None
    metadata: dict[str, Any] | None = None
    fields: list[FieldPermission] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "ref": self.ref.to_dict(),
                "type": self.type,
                "visibility": self.visibility,
                "sensitivity": self.sensitivity,
                "description": self.description,
                "schema": self.schema,
                "data": self.data,
                "metadata": self.metadata,
                "fields": [f.to_dict() for f in self.fields] if self.fields is not None else None,
                "capabilities": [c.to_dict() for c in self.capabilities],
            }
        )


@dataclass
class AuthorizedView:
    view_id: str
    subject_id: str
    generated_at: str
    policy_version: str
    resources: list[AuthorizedResource]
    capabilities: list[AuthorizedCapability]
    global_obligations: list[Obligation] = field(default_factory=list)
    goal: str | None = None
    purpose: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "viewId": self.view_id,
                "subjectId": self.subject_id,
                "goal": self.goal,
                "purpose": self.purpose,
                "generatedAt": self.generated_at,
                "policyVersion": self.policy_version,
                "resources": [r.to_dict() for r in self.resources],
                "capabilities": [c.to_dict() for c in self.capabilities],
                "globalObligations": copy.deepcopy(self.global_obligations),
            }
        )


@dataclass
class Confirmation:
    input_hash: str
    confirmed_by: str
    approver_subject: Subject | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "inputHash": self.input_hash,
            "confirmedBy": self.confirmed_by,
        }
        if self.approver_subject is not None:
            out["approverSubject"] = self.approver_subject.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: Confirmation | Mapping[str, Any]) -> Confirmation:
        if isinstance(data, cls):
            return data
        raw_approver = data.get("approverSubject", data.get("approver_subject"))
        return cls(
            input_hash=str(data.get("inputHash", data.get("input_hash", ""))),
            confirmed_by=str(data.get("confirmedBy", data.get("confirmed_by", ""))),
            approver_subject=Subject.from_dict(raw_approver) if raw_approver is not None else None,
        )


class ExecutionContext(dict):
    """Dict-compatible execution context with attribute access for request_id, idempotency_key, actor_id, signal, on_progress."""

    def __init__(
        self,
        base: Mapping[str, Any] | None = None,
        *,
        request_id: str,
        idempotency_key: str | None = None,
        actor_id: str | None = None,
        signal: AbortSignal | None = None,
        on_progress: Callable[[ProgressChunk], None] | None = None,
    ) -> None:
        super().__init__(base or {})
        self.request_id = request_id
        self.idempotency_key = idempotency_key
        self.actor_id = actor_id
        self.signal = signal
        self.on_progress = on_progress
        self["requestId"] = request_id
        if idempotency_key is not None:
            self["idempotencyKey"] = idempotency_key
        if actor_id is not None:
            self["actorId"] = actor_id

    @property
    def purpose(self) -> str | None:
        v = self.get("purpose")
        return v if isinstance(v, str) else None

    @property
    def channel(self) -> str | None:
        v = self.get("channel")
        return v if isinstance(v, str) else None


@dataclass
class DelegationGrant:
    id: str
    from_subject: Subject
    to_subject: Subject
    capability: str
    operations: list[Operation]
    expires_at: str
    scope: Scope | None = None
    purpose: str | None = None
    obligations: list[Obligation] | None = None
    parent_grant_id: str | None = None
    max_depth: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "id": self.id,
                "from": self.from_subject.to_dict(),
                "to": self.to_subject.to_dict(),
                "capability": self.capability,
                "operations": list(self.operations),
                "scope": copy.deepcopy(self.scope) if self.scope is not None else None,
                "purpose": self.purpose,
                "obligations": copy.deepcopy(self.obligations) if self.obligations is not None else None,
                "expiresAt": self.expires_at,
                "parentGrantId": self.parent_grant_id,
                "maxDepth": self.max_depth,
            }
        )

    @classmethod
    def from_dict(cls, data: DelegationGrant | Mapping[str, Any]) -> DelegationGrant:
        if isinstance(data, cls):
            return data
        raw_from = data.get("from", data.get("from_subject"))
        raw_to = data.get("to", data.get("to_subject"))
        raw_ops = data.get("operations", [])
        raw_scope = data.get("scope")
        raw_obs = data.get("obligations")
        raw_md = data.get("maxDepth", data.get("max_depth"))
        return cls(
            id=str(data["id"]),
            from_subject=Subject.from_dict(raw_from),
            to_subject=Subject.from_dict(raw_to),
            capability=str(data["capability"]),
            operations=list(raw_ops) if isinstance(raw_ops, list) else [],
            scope=copy.deepcopy(raw_scope) if raw_scope is not None else None,
            purpose=data.get("purpose"),
            obligations=copy.deepcopy(raw_obs) if raw_obs is not None else None,
            expires_at=str(data.get("expiresAt", data.get("expires_at", ""))),
            parent_grant_id=data.get("parentGrantId", data.get("parent_grant_id")),
            max_depth=int(raw_md) if raw_md is not None else None,
        )


@dataclass
class ExecutionRequest:
    subject: Subject
    capability: str
    input: Any
    context: RequestContext = field(default_factory=dict)
    request_id: str | None = None
    operation: Operation | None = None
    resource: ResourceRef | None = None
    scope: Scope | None = None
    purpose: str | None = None
    action_token: str | None = None
    confirmation: Confirmation | None = None
    idempotency_key: str | None = None
    delegation: DelegationGrant | None = None
    signal: AbortSignal | None = None
    on_progress: Callable[[ProgressChunk], None] | None = None
    on_behalf_of: ActorRef | None = None


@dataclass
class Receipt:
    id: str
    status: ReceiptStatus
    actor: ActorRef
    capability: str
    decision: Decision
    created_at: str
    on_behalf_of: ActorRef | None = None
    delegation_chain: list[str] | None = None
    approved_by: str | None = None
    provenance: list[str] | None = None
    operation: Operation | None = None
    resource_refs: list[ResourceRef] | None = None
    input_hash: str | None = None
    confirmation: Confirmation | None = None
    result_summary: Any = None
    reversible_by: str | None = None
    reversed_at: str | None = None
    scrubbed: bool | None = None
    seq: int | None = None
    prev_hash: str | None = None
    event_hash: str | None = None
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "id": self.id,
                "status": self.status,
                "actor": self.actor.to_dict(),
                "onBehalfOf": self.on_behalf_of.to_dict() if self.on_behalf_of is not None else None,
                "delegationChain": list(self.delegation_chain) if self.delegation_chain is not None else None,
                "approvedBy": self.approved_by,
                "provenance": list(self.provenance) if self.provenance is not None else None,
                "capability": self.capability,
                "operation": self.operation,
                "resourceRefs": [r.to_dict() for r in self.resource_refs] if self.resource_refs is not None else None,
                "inputHash": self.input_hash,
                "decision": self.decision.to_dict(),
                "confirmation": self.confirmation.to_dict() if self.confirmation is not None else None,
                "resultSummary": self.result_summary,
                "reversibleBy": self.reversible_by,
                "reversedAt": self.reversed_at,
                "scrubbed": True if self.scrubbed else None,
                "seq": self.seq,
                "prevHash": self.prev_hash,
                "eventHash": self.event_hash,
                "signature": self.signature,
                "createdAt": self.created_at,
            }
        )

    @classmethod
    def from_dict(cls, data: Receipt | Mapping[str, Any]) -> Receipt:
        if isinstance(data, cls):
            return data
        raw_obo = data.get("onBehalfOf", data.get("on_behalf_of"))
        raw_refs = data.get("resourceRefs", data.get("resource_refs"))
        raw_conf = data.get("confirmation")
        raw_seq = data.get("seq")
        return cls(
            id=str(data["id"]),
            status=data["status"],
            actor=ActorRef.from_dict(data["actor"]),
            on_behalf_of=ActorRef.from_dict(raw_obo) if raw_obo is not None else None,
            delegation_chain=list(data["delegationChain"]) if data.get("delegationChain") is not None else (list(data["delegation_chain"]) if data.get("delegation_chain") is not None else None),
            approved_by=data.get("approvedBy", data.get("approved_by")),
            provenance=list(data["provenance"]) if data.get("provenance") is not None else None,
            capability=str(data["capability"]),
            operation=data.get("operation"),
            resource_refs=[ResourceRef.from_dict(r) for r in raw_refs] if isinstance(raw_refs, list) else None,
            input_hash=data.get("inputHash", data.get("input_hash")),
            decision=Decision.from_dict(data["decision"]),
            confirmation=Confirmation.from_dict(raw_conf) if raw_conf is not None else None,
            result_summary=data.get("resultSummary", data.get("result_summary")),
            reversible_by=data.get("reversibleBy", data.get("reversible_by")),
            reversed_at=data.get("reversedAt", data.get("reversed_at")),
            scrubbed=True if data.get("scrubbed") else None,
            seq=int(raw_seq) if raw_seq is not None else None,
            prev_hash=data.get("prevHash", data.get("prev_hash")),
            event_hash=data.get("eventHash", data.get("event_hash")),
            signature=data.get("signature"),
            created_at=str(data.get("createdAt", data.get("created_at", ""))),
        )


@dataclass
class ReceiptQuery:
    request_id: str | None = None
    actor_id: str | None = None
    capability: str | None = None
    status: ReceiptStatus | None = None
    limit: int | None = None
    offset: int | None = None

    @classmethod
    def from_input(cls, data: ReceiptQuery | Mapping[str, Any] | None) -> ReceiptQuery:
        if data is None:
            return cls()
        if isinstance(data, cls):
            return data
        return cls(
            request_id=data.get("requestId", data.get("request_id")),
            actor_id=data.get("actorId", data.get("actor_id")),
            capability=data.get("capability"),
            status=data.get("status"),
            limit=data.get("limit"),
            offset=data.get("offset"),
        )


@dataclass
class ReceiptChainVerification:
    valid: bool
    checked: int
    broken_at_seq: int | None = None
    broken_receipt_id: str | None = None


@dataclass
class DeniedReceiptContext:
    operation: Operation
    capability: str
    actor: ActorRef
    reason_code: str
    subject: Subject | None = None


@dataclass
class ResultSummaryContext:
    operation: Operation
    capability: str
    status: ReceiptStatus
    result: Any


@dataclass
class ApproverContext:
    subject: Subject
    approver: Subject
    capability: Capability
    input: Any


@dataclass
class PreparedPreview:
    capability: str
    input: Any
    side_effects: list[str]
    risk: Risk
    ui_hints: UiHints | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "capability": self.capability,
                "input": self.input,
                "sideEffects": list(self.side_effects),
                "risk": self.risk,
                "uiHints": self.ui_hints.to_dict() if self.ui_hints is not None else None,
            }
        )


@dataclass
class PreparedActionResult:
    request: ExecutionRequest
    input_hash: str
    preview: PreparedPreview
    obligations: list[Obligation]
    requires_confirmation: bool


@dataclass
class PreparedReadRequest:
    request_id: str
    subject: Subject
    resource: str
    context: RequestContext = field(default_factory=dict)
    query: dict[str, Any] | None = None
    fields: list[str] | None = None
    scope: Scope | None = None
    purpose: str | None = None


@dataclass
class PreparedReadResult:
    request: PreparedReadRequest
    input_hash: str
    obligations: list[Obligation]
    requires_confirmation: bool


@dataclass
class ExecuteWithResult:
    receipt: Receipt
    result: Any = None


@dataclass
class ReadResult:
    items: list[Any]
    receipt_id: str
    provenance_tags: list[str]


@dataclass
class SimulateResult:
    decision: Decision
    matched_policies: list[Policy]
    matching_delegations: list[DelegationGrant]


@dataclass
class ApprovalTokenVerification:
    valid: bool
    approver_id: str | None = None
    reason: str | None = None


@dataclass
class ResourceEvent:
    resource: ResourceRef
    type: str
    data: Any = None


@dataclass
class Subscription:
    on: Callable[[Literal["event", "access_removed"], Callable[[ResourceEvent], None]], None]
    close: Callable[[], None]


@runtime_checkable
class ReceiptSink(Protocol):
    async def append(self, receipt: Receipt) -> None: ...
    def all(self) -> list[Receipt]: ...


@runtime_checkable
class ExecutionAdapter(Protocol):
    capability_id: str

    async def invoke(self, input_value: Any, context: ExecutionContext) -> Any: ...


@runtime_checkable
class ResourceAdapter(Protocol):
    resource_id: str

    async def read(self, request: dict[str, Any]) -> list[Any]: ...


WriteDeniedReceipts = Union[bool, Callable[[DeniedReceiptContext], bool]]
ApproverPolicy = Callable[[ApproverContext], Union[bool, Awaitable[bool]]]


# ---------------------------------------------------------------------------
# Constants & Canonicalization / Hashing
# ---------------------------------------------------------------------------

GENESIS_RECEIPT_HASH = "0" * 64
DEFAULT_MAX_MEMORY_RECEIPTS = 10_000
FORBIDDEN_PATH_KEYS = frozenset({"__proto__", "constructor", "prototype"})
MAX_SCHEMA_DEPTH = 32
MAX_SUBSET_STATES = 4096
GB_TAG_KEY = "__gb_tag__"

SENSITIVITY_RANK: dict[Sensitivity, int] = {
    "public": 0,
    "personal": 1,
    "confidential": 2,
    "restricted": 3,
}

MAX_SAFE_REGEX_LENGTH = 256
MAX_PREPARED_ENTRIES = 2048
MAX_CONSUMED_PREPARED = 4096
MAX_IDEMPOTENCY_ENTRIES = 4096
MAX_RATE_LIMIT_KEYS = 4096
MAX_BUDGET_KEYS = 4096
DEFAULT_PREPARED_TTL_MS = 15 * 60_000
MAX_ACTION_TOKENS = 4096
MAX_MCP_SUBSCRIPTIONS = 1024


def _regex_flags_to_js(flags: int) -> str:
    out = ""
    if flags & re.IGNORECASE:
        out += "i"
    if flags & re.MULTILINE:
        out += "m"
    if flags & re.DOTALL:
        out += "s"
    if flags & re.UNICODE:
        out += "u"
    return out


def canonicalize(value: Any, _seen: set[int] | None = None) -> Any:
    if value is None:
        return None
    if value is UNDEFINED:
        return {GB_TAG_KEY: "Undefined"}
    if isinstance(value, BigIntValue):
        return {GB_TAG_KEY: "BigInt", "v": str(value.value)}
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            if math.isnan(value):
                tag_v = "NaN"
            elif value > 0:
                tag_v = "Infinity"
            else:
                tag_v = "-Infinity"
            return {GB_TAG_KEY: "Number", "v": tag_v}
        if value == 0.0:
            return 0
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, str):
        return value

    seen = _seen if _seen is not None else set()
    obj_id = id(value)
    if obj_id in seen:
        raise ValueError("GB_CIRCULAR_INPUT")
    seen.add(obj_id)
    try:
        if isinstance(value, datetime):
            return {GB_TAG_KEY: "Date", "v": to_iso_ms(value)}
        if isinstance(value, re.Pattern):
            return {GB_TAG_KEY: "RegExp", "s": value.pattern, "f": _regex_flags_to_js(value.flags)}
        if isinstance(value, (bytes, bytearray, memoryview)):
            return {GB_TAG_KEY: "Uint8Array", "v": base64.b64encode(bytes(value)).decode("ascii")}
        if isinstance(value, (set, frozenset)):
            return {GB_TAG_KEY: "Set", "v": [canonicalize(item, seen) for item in value]}
        if isinstance(value, (list, tuple)):
            return [canonicalize(item, seen) for item in value]
        if isinstance(value, Mapping):
            keys = sorted(value.keys())
            entries = [[k, canonicalize(value[k], seen)] for k in keys]
            if GB_TAG_KEY in value:
                return {GB_TAG_KEY: "Object", "v": entries}
            return {k: v for k, v in entries}
        if hasattr(value, "to_dict") and callable(value.to_dict):
            return canonicalize(value.to_dict(), seen)
        return value
    finally:
        seen.discard(obj_id)


def canonical_json(value: Any) -> str:
    return json.dumps(canonicalize(value), separators=(",", ":"), ensure_ascii=False)


def _digest(payload: str, confirmation_key: str | None = None) -> str:
    encoded = payload.encode("utf-8")
    if confirmation_key:
        return hmac.new(confirmation_key.encode("utf-8"), encoded, hashlib.sha256).hexdigest()
    return hashlib.sha256(encoded).hexdigest()


def _hash_value(value: Any, confirmation_key: str | None = None) -> str:
    return _digest(canonical_json(value), confirmation_key)


def hashes_match(left: str, right: str) -> bool:
    a = left.encode("utf-8")
    b = right.encode("utf-8")
    if len(a) != len(b):
        return False
    return hmac.compare_digest(a, b)


def canonical_input_hash(input_value: Any, confirmation_key: str | None = None) -> str:
    return _hash_value(input_value, confirmation_key)


def canonical_confirmation_hash(
    binding: Mapping[str, Any],
    confirmation_key: str | None = None,
) -> str:
    """Compute canonical confirmation hash over capability/operation/input/policyVersion/subjectId/scope/purpose/requestId."""
    wire: dict[str, Any] = {
        "capability": binding["capability"],
        "operation": binding["operation"],
        "input": binding["input"],
    }
    pv = binding.get("policyVersion", binding.get("policy_version"))
    if pv is not None:
        wire["policyVersion"] = pv
    sid = binding.get("subjectId", binding.get("subject_id"))
    if sid is not None:
        wire["subjectId"] = sid
    if "scope" in binding and binding["scope"] is not None:
        wire["scope"] = binding["scope"]
    if "purpose" in binding and binding["purpose"] is not None:
        wire["purpose"] = binding["purpose"]
    rid = binding.get("requestId", binding.get("request_id"))
    if rid is not None:
        wire["requestId"] = rid
    return _hash_value(wire, confirmation_key)


def operation_from_capability_id(capability_id: str) -> Operation:
    suffix = capability_id.split(".")[-1] if capability_id else ""
    return suffix if is_known_operation(suffix) else "read"  # type: ignore[return-value]


def is_known_operation(value: Any) -> bool:
    return isinstance(value, str) and value in OPERATIONS


# ---------------------------------------------------------------------------
# Receipt Hashing, Verification, Scrubbing & Sinks
# ---------------------------------------------------------------------------

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


def compute_receipt_hash(receipt: Receipt, prev_hash: str) -> str:
    payload = {
        "id": receipt.id,
        "seq": receipt.seq if receipt.seq is not None else 0,
        "status": receipt.status,
        "actor": receipt.actor.to_dict(),
        "onBehalfOf": receipt.on_behalf_of.to_dict() if receipt.on_behalf_of is not None else None,
        "delegationChain": list(receipt.delegation_chain) if receipt.delegation_chain is not None else None,
        "approvedBy": receipt.approved_by,
        "provenance": list(receipt.provenance) if receipt.provenance is not None else None,
        "capability": receipt.capability,
        "operation": receipt.operation,
        "resourceRefs": [r.to_dict() for r in receipt.resource_refs] if receipt.resource_refs is not None else None,
        "inputHash": receipt.input_hash,
        "decision": {
            "requestId": receipt.decision.request_id,
            "effect": receipt.decision.effect,
            "reasonCode": receipt.decision.reason_code,
            "matchedPolicies": list(receipt.decision.matched_policies),
            "obligations": copy.deepcopy(receipt.decision.obligations),
            "policyVersion": receipt.decision.policy_version,
            "expiresAt": receipt.decision.expires_at,
        },
        "reversibleBy": receipt.reversible_by,
        "createdAt": receipt.created_at,
        "prevHash": prev_hash,
    }
    normalized = json.loads(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
    return hashlib.sha256(canonical_json(normalized).encode("utf-8")).hexdigest()


def verify_receipt_chain(
    receipts: Sequence[Receipt],
    *,
    expected_first_prev_hash: str | None = None,
    allow_unchained: bool | None = None,
) -> ReceiptChainVerification:
    prev_hash = expected_first_prev_hash if expected_first_prev_hash is not None else GENESIS_RECEIPT_HASH
    checked = 0
    has_any_chained = any(bool(r.event_hash) or bool(r.prev_hash) for r in receipts)
    strict = allow_unchained is False or has_any_chained
    for receipt in receipts:
        if not receipt.event_hash or not receipt.prev_hash:
            if strict:
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )
            continue
        checked += 1
        if receipt.prev_hash != prev_hash:
            return ReceiptChainVerification(
                valid=False,
                checked=checked,
                broken_at_seq=receipt.seq,
                broken_receipt_id=receipt.id,
            )
        if receipt.scrubbed:
            # Scrubbed receipts retain their original event_hash tombstone so downstream chain links stay verifiable.
            if len(receipt.event_hash) != 64 or not _HEX_64_RE.match(receipt.event_hash):
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )
            prev_hash = receipt.event_hash
            continue
        expected = compute_receipt_hash(receipt, prev_hash)
        if not hashes_match(receipt.event_hash, expected):
            return ReceiptChainVerification(
                valid=False,
                checked=checked,
                broken_at_seq=receipt.seq,
                broken_receipt_id=receipt.id,
            )
        prev_hash = receipt.event_hash
    return ReceiptChainVerification(valid=True, checked=checked)


def pick_ids_and_counts(result: Any) -> Any:
    if result is None:
        return None
    if isinstance(result, list):
        ids: list[str | int | float] = []
        for item in result:
            if isinstance(item, str) or _is_finite_number(item):
                ids.append(item)
            elif isinstance(item, Mapping):
                item_id = item.get("id")
                if isinstance(item_id, str) or _is_finite_number(item_id):
                    ids.append(item_id)
        return {"count": len(result), "ids": ids} if ids else {"count": len(result)}
    if not isinstance(result, Mapping):
        return None
    output: dict[str, Any] = {}
    for key, value in result.items():
        if key == "id" or key.endswith("Id"):
            if isinstance(value, str) or _is_finite_number(value):
                output[key] = value
        elif key == "ids" or key.endswith("Ids"):
            if isinstance(value, list):
                ids_list = [item for item in value if isinstance(item, str) or _is_finite_number(item)]
                if ids_list:
                    output[key] = ids_list
        elif key in ("count", "length") or key.endswith("Count"):
            if _is_finite_number(value):
                output[key] = value
    return output if output else None


def default_summarize_result(context: ResultSummaryContext) -> Any:
    if context.operation == "delete":
        return None
    return pick_ids_and_counts(context.result)


def receipt_references_resource(receipt: Receipt, resource_id: str) -> bool:
    if receipt.capability == resource_id:
        return True
    return any(ref.id == resource_id for ref in (receipt.resource_refs or []))


def strip_receipt_content(receipt: Receipt) -> Receipt:
    return Receipt(
        id=receipt.id,
        status=receipt.status,
        actor=receipt.actor,
        capability=receipt.capability,
        operation=receipt.operation,
        resource_refs=receipt.resource_refs,
        decision=receipt.decision,
        scrubbed=True if receipt.event_hash is not None else None,
        seq=receipt.seq,
        prev_hash=receipt.prev_hash,
        event_hash=receipt.event_hash,
        signature=receipt.signature,
        created_at=receipt.created_at,
    )


def scrub_receipts_for_resource(receipts: Sequence[Receipt], resource_id: str) -> list[Receipt]:
    return [
        strip_receipt_content(receipt) if receipt_references_resource(receipt, resource_id) else receipt
        for receipt in receipts
    ]


class MemoryReceiptSink:
    def __init__(self, *, max_entries: int = DEFAULT_MAX_MEMORY_RECEIPTS, hash_chain: bool = True) -> None:
        self._entries: list[Receipt] = []
        self._max_entries = max_entries
        self._hash_chain = hash_chain
        self._chain_anchor_hash = GENESIS_RECEIPT_HASH
        self._last_hash = GENESIS_RECEIPT_HASH
        self._next_seq = 0

    async def append_with_signer(
        self,
        receipt: Receipt,
        signer: Callable[[Receipt], Union[str, Awaitable[str]]] | None = None,
    ) -> None:
        prev_last_hash = self._last_hash
        prev_next_seq = self._next_seq
        assigned_chain = False
        if self._hash_chain and not receipt.event_hash:
            seq = self._next_seq + 1
            prev_hash = self._last_hash
            receipt.seq = seq
            receipt.prev_hash = prev_hash
            receipt.event_hash = compute_receipt_hash(receipt, prev_hash)
            assigned_chain = True
        try:
            if signer is not None:
                receipt.signature = await maybe_await(signer(receipt))
            if assigned_chain:
                assert receipt.seq is not None and receipt.event_hash is not None
                self._next_seq = receipt.seq
                self._last_hash = receipt.event_hash
            elif receipt.event_hash:
                self._last_hash = receipt.event_hash
                if receipt.seq is not None and receipt.seq > self._next_seq:
                    self._next_seq = receipt.seq
            self._entries.append(receipt)
            if self._max_entries > 0 and len(self._entries) > self._max_entries:
                dropped = self._entries[: len(self._entries) - self._max_entries]
                del self._entries[: len(self._entries) - self._max_entries]
                last_dropped = dropped[-1] if dropped else None
                if last_dropped is not None and last_dropped.event_hash:
                    self._chain_anchor_hash = last_dropped.event_hash
        except Exception:
            self._last_hash = prev_last_hash
            self._next_seq = prev_next_seq
            raise

    async def append(self, receipt: Receipt) -> None:
        await self.append_with_signer(receipt)

    def all(self) -> list[Receipt]:
        return list(self._entries)

    def find(self, query: ReceiptQuery | Mapping[str, Any] | None = None, **kwargs: Any) -> list[Receipt]:
        q = ReceiptQuery.from_input(query if query is not None else kwargs)
        filtered = [
            r
            for r in self._entries
            if (not q.request_id or r.decision.request_id == q.request_id)
            and (not q.actor_id or r.actor.id == q.actor_id)
            and (not q.capability or r.capability == q.capability)
            and (not q.status or r.status == q.status)
        ]
        if q.offset is not None or q.limit is not None:
            start = max(0, q.offset or 0)
            end = start + max(0, q.limit) if q.limit is not None else None
            return filtered[start:end]
        return filtered

    def verify_chain(self) -> ReceiptChainVerification:
        return verify_receipt_chain(self._entries, expected_first_prev_hash=self._chain_anchor_hash)

    def scrub_for_resource(self, resource_id: str) -> list[Receipt]:
        for i, receipt in enumerate(self._entries):
            if receipt_references_resource(receipt, resource_id):
                self._entries[i] = strip_receipt_content(receipt)
        return self.all()


class PersistentReceiptSink:
    def __init__(
        self,
        persistence: GrantboundPersistence,
        *,
        max_mirror_entries: int = DEFAULT_MAX_MEMORY_RECEIPTS,
        hash_chain: bool = True,
    ) -> None:
        self._persistence = persistence
        self._mirror: list[Receipt] = []
        self._seen: set[str] = set()
        self._max_mirror_entries = max_mirror_entries
        self._hash_chain = hash_chain
        self._chain_anchor_hash = GENESIS_RECEIPT_HASH
        self._last_hash = GENESIS_RECEIPT_HASH
        self._next_seq = 0
        self._append_lock = asyncio.Lock()

    async def hydrate(self) -> None:
        existing = await self._persistence.receipts(ReceiptQuery(limit=self._max_mirror_entries))
        chronological = list(reversed(existing))
        chronological.sort(key=lambda r: (0 if r.seq is not None else 1, r.seq if r.seq is not None else 0, r.created_at))
        self._mirror.clear()
        self._seen.clear()
        self._chain_anchor_hash = GENESIS_RECEIPT_HASH
        self._last_hash = GENESIS_RECEIPT_HASH
        self._next_seq = 0
        for r in chronological:
            if r.id in self._seen:
                continue
            self._seen.add(r.id)
            self._mirror.append(r)
            if r.event_hash:
                self._last_hash = r.event_hash
            if r.seq is not None and r.seq > self._next_seq:
                self._next_seq = r.seq
        if self._mirror and self._mirror[0].prev_hash:
            self._chain_anchor_hash = self._mirror[0].prev_hash
        if self._max_mirror_entries > 0 and len(self._mirror) > self._max_mirror_entries:
            dropped = self._mirror[: len(self._mirror) - self._max_mirror_entries]
            del self._mirror[: len(self._mirror) - self._max_mirror_entries]
            for r in dropped:
                self._seen.discard(r.id)
            last_dropped = dropped[-1] if dropped else None
            if last_dropped is not None and last_dropped.event_hash:
                self._chain_anchor_hash = last_dropped.event_hash

    async def append_with_signer(
        self,
        receipt: Receipt,
        signer: Callable[[Receipt], Union[str, Awaitable[str]]] | None = None,
    ) -> None:
        async with self._append_lock:
            prev_last_hash = self._last_hash
            prev_next_seq = self._next_seq
            assigned_chain = False
            if self._hash_chain and not receipt.event_hash:
                seq = self._next_seq + 1
                prev_hash = self._last_hash
                receipt.seq = seq
                receipt.prev_hash = prev_hash
                receipt.event_hash = compute_receipt_hash(receipt, prev_hash)
                assigned_chain = True
            try:
                if signer is not None:
                    receipt.signature = await maybe_await(signer(receipt))
                await self._persistence.append_receipt(receipt)
                if assigned_chain:
                    assert receipt.seq is not None and receipt.event_hash is not None
                    self._next_seq = receipt.seq
                    self._last_hash = receipt.event_hash
                elif receipt.event_hash:
                    self._last_hash = receipt.event_hash
                    if receipt.seq is not None and receipt.seq > self._next_seq:
                        self._next_seq = receipt.seq
                if receipt.id not in self._seen:
                    self._seen.add(receipt.id)
                    self._mirror.append(receipt)
                    if self._max_mirror_entries > 0 and len(self._mirror) > self._max_mirror_entries:
                        dropped = self._mirror[: len(self._mirror) - self._max_mirror_entries]
                        del self._mirror[: len(self._mirror) - self._max_mirror_entries]
                        for r in dropped:
                            self._seen.discard(r.id)
                        last_dropped = dropped[-1] if dropped else None
                        if last_dropped is not None and last_dropped.event_hash:
                            self._chain_anchor_hash = last_dropped.event_hash
            except Exception:
                self._last_hash = prev_last_hash
                self._next_seq = prev_next_seq
                raise

    async def append(self, receipt: Receipt) -> None:
        await self.append_with_signer(receipt)

    def all(self) -> list[Receipt]:
        return list(self._mirror)

    def find(self, query: ReceiptQuery | Mapping[str, Any] | None = None, **kwargs: Any) -> list[Receipt]:
        q = ReceiptQuery.from_input(query if query is not None else kwargs)
        filtered = [
            r
            for r in self._mirror
            if (not q.request_id or r.decision.request_id == q.request_id)
            and (not q.actor_id or r.actor.id == q.actor_id)
            and (not q.capability or r.capability == q.capability)
            and (not q.status or r.status == q.status)
        ]
        if q.offset is not None or q.limit is not None:
            start = max(0, q.offset or 0)
            end = start + max(0, q.limit) if q.limit is not None else None
            return filtered[start:end]
        return filtered

    def verify_chain(self) -> ReceiptChainVerification:
        return verify_receipt_chain(self._mirror, expected_first_prev_hash=self._chain_anchor_hash)

    def scrub_for_resource(
        self,
        resource_id: str,
        track: Callable[[Callable[[], Awaitable[Any]], str], None] | None = None,
    ) -> list[Receipt]:
        for i, receipt in enumerate(self._mirror):
            if receipt_references_resource(receipt, resource_id):
                self._mirror[i] = strip_receipt_content(receipt)
        if track is not None:
            track(lambda rid=resource_id: self._persistence.scrub_receipts_for_resource(rid), "scrub_receipts_for_resource")
        else:
            try:
                loop = asyncio.get_running_loop()

                async def _scrub() -> None:
                    try:
                        await self._persistence.scrub_receipts_for_resource(resource_id)
                    except Exception as exc:
                        logger.error("Grantbound persistence scrub_receipts_for_resource failed: %s", exc)

                loop.create_task(_scrub())
            except RuntimeError:
                pass
        return self.all()


# ---------------------------------------------------------------------------
# Matching, Redaction, Glob NFA Inclusion, Safe Regex, Conditions, Schema
# ---------------------------------------------------------------------------


def _matches_scope(required: Scope | None, actual: Scope | None) -> bool:
    if not required:
        return True
    if not actual:
        return False
    for key, value in required.items():
        if key not in actual:
            return False
        got = actual[key]
        if isinstance(value, list) and isinstance(got, list):
            if len(got) != len(value) or any(a != b or type(a) is not type(b) for a, b in zip(got, value)):
                return False
        elif got != value or (isinstance(got, bool) != isinstance(value, bool)):
            return False
    return True


def _matches_principal(selector: PrincipalSelector, subj: Subject) -> bool:
    if "any" in selector:
        return selector["any"] is True
    if "id" in selector:
        return selector["id"] == subj.id
    if "ids" in selector:
        ids = selector.get("ids")
        return isinstance(ids, list) and subj.id in ids
    if "type" in selector:
        return selector["type"] == subj.type
    if "roles" in selector:
        target_roles = selector.get("roles")
        if not isinstance(target_roles, list) or len(target_roles) == 0:
            return False
        subj_role = subj.attributes.get("role") if isinstance(subj.attributes.get("role"), str) else None
        subj_roles = subj.attributes.get("roles") if isinstance(subj.attributes.get("roles"), list) else []
        return any(isinstance(r, str) and len(r) > 0 and (subj_role == r or r in subj_roles) for r in target_roles)
    role = selector.get("role")
    if not isinstance(role, str) or len(role) == 0:
        return False
    if subj.attributes.get("role") == role:
        return True
    roles = subj.attributes.get("roles")
    return isinstance(roles, list) and role in roles


def _is_plain_data_dict(value: Any) -> bool:
    return isinstance(value, dict)


def redact_value(value: Any, paths: Sequence[str], _seen: set[int] | None = None) -> Any:
    if value is None or not paths:
        return value
    seen = _seen if _seen is not None else set()
    if isinstance(value, list):
        obj_id = id(value)
        if obj_id in seen:
            return value
        seen.add(obj_id)
        try:
            return [redact_value(item, paths, seen) for item in value]
        finally:
            seen.discard(obj_id)
    if not _is_plain_data_dict(value):
        return value
    obj_id = id(value)
    if obj_id in seen:
        return value
    seen.add(obj_id)
    try:
        output = dict(value)
        for path in paths:
            parts = path.split(".")
            head, tail = parts[0], parts[1:]
            if not head or head in FORBIDDEN_PATH_KEYS:
                continue
            if head not in output:
                continue
            if not tail:
                del output[head]
            else:
                output[head] = _redact_path(output[head], tail, seen)
        return output
    finally:
        seen.discard(obj_id)


def _redact_path(value: Any, path: list[str], seen: set[int]) -> Any:
    if value is None:
        return value
    if isinstance(value, list):
        obj_id = id(value)
        if obj_id in seen:
            return value
        seen.add(obj_id)
        try:
            return [_redact_path(item, path, seen) for item in value]
        finally:
            seen.discard(obj_id)
    if not _is_plain_data_dict(value):
        return value
    obj_id = id(value)
    if obj_id in seen:
        return value
    seen.add(obj_id)
    try:
        output = dict(value)
        head, tail = path[0], path[1:]
        if head and head not in FORBIDDEN_PATH_KEYS and head in output:
            if not tail:
                del output[head]
            else:
                output[head] = _redact_path(output[head], tail, seen)
        return output
    finally:
        seen.discard(obj_id)


_GlobToken = tuple[str, str]  # ("dstar", "") | ("star", "") | ("lit", ch)
_glob_token_cache: dict[str, list[_GlobToken]] = {}


def _tokenize_glob(pattern: str) -> list[_GlobToken]:
    cached = _glob_token_cache.get(pattern)
    if cached is not None:
        return cached
    tokens: list[_GlobToken] = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i] == "*":
            stars = 1
            while i + 1 < n and pattern[i + 1] == "*":
                stars += 1
                i += 1
            nxt: _GlobToken = ("dstar", "") if stars >= 2 else ("star", "")
            prev = tokens[-1] if tokens else None
            if prev is not None and prev[0] == "dstar":
                i += 1
                continue
            if prev is not None and prev[0] == "star" and nxt[0] == "dstar":
                tokens[-1] = nxt
                i += 1
                continue
            if prev is not None and prev[0] == "star" and nxt[0] == "star":
                i += 1
                continue
            tokens.append(nxt)
        else:
            tokens.append(("lit", pattern[i]))
        i += 1
    if len(_glob_token_cache) >= 512:
        _glob_token_cache.clear()
    _glob_token_cache[pattern] = tokens
    return tokens


def matches_resource_pattern(pattern: str, resource_id: str) -> bool:
    if pattern == resource_id or pattern == "**":
        return True
    if "*" not in pattern:
        return False
    if pattern == "*":
        return "/" not in resource_id
    tokens = _tokenize_glob(pattern)
    r_len = len(resource_id)
    prev = bytearray(r_len + 1)
    curr = bytearray(r_len + 1)
    prev[0] = 1

    for kind, ch in tokens:
        for idx in range(r_len + 1):
            curr[idx] = 0
        if kind == "dstar":
            seen = 0
            for j in range(r_len + 1):
                if prev[j]:
                    seen = 1
                curr[j] = seen
        elif kind == "star":
            seen = 0
            for j in range(r_len + 1):
                if prev[j]:
                    seen = 1
                curr[j] = seen
                if j < r_len and resource_id[j] == "/":
                    seen = 0
        else:
            for j in range(r_len):
                if prev[j] and resource_id[j] == ch:
                    curr[j + 1] = 1
        prev, curr = curr, prev
    return prev[r_len] == 1


def is_pattern_subset_of(parent_pattern: str, child_pattern: str) -> bool:
    """Exact NFA bitmask inclusion over glob tokens to prevent wildcard escalation (including * -> **)."""
    if parent_pattern == child_pattern or parent_pattern == "**":
        return True
    if child_pattern == "**":
        return False
    if "*" not in parent_pattern:
        return child_pattern == parent_pattern
    if "*" not in child_pattern:
        return matches_resource_pattern(parent_pattern, child_pattern)

    p_tokens = _tokenize_glob(parent_pattern)
    c_tokens = _tokenize_glob(child_pattern)
    p_len = len(p_tokens)
    accept_bit = 1 << p_len

    parent_chars = {ch for kind, ch in p_tokens if kind == "lit"}
    code = 0
    while chr(code) in parent_chars or chr(code) == "/":
        code += 1
    other_char = chr(code)
    non_slash_alphabet = [other_char] + [ch for ch in parent_chars if ch != "/"]
    full_alphabet = non_slash_alphabet + ["/"]

    def eps_closure(mask: int) -> int:
        cur = mask
        for i in range(p_len):
            bit = 1 << i
            if cur & bit:
                if p_tokens[i][0] in ("star", "dstar"):
                    cur |= 1 << (i + 1)
        return cur

    def step_parent(mask: int, ch: str) -> int:
        nxt = 0
        for i in range(p_len):
            bit = 1 << i
            if not (mask & bit):
                continue
            kind, lit = p_tokens[i]
            if kind == "dstar":
                nxt |= bit
            elif kind == "star":
                if ch != "/":
                    nxt |= bit
            elif lit == ch:
                nxt |= 1 << (i + 1)
        return eps_closure(nxt)

    start_mask = eps_closure(1)
    visited: set[tuple[int, int]] = {(0, start_mask)}
    queue: list[tuple[int, int]] = [(0, start_mask)]
    head = 0

    while head < len(queue):
        if len(visited) > MAX_SUBSET_STATES:
            return False
        c_idx, mask = queue[head]
        head += 1
        if c_idx == len(c_tokens):
            if (mask & accept_bit) == 0:
                return False
            continue
        c_kind, c_lit = c_tokens[c_idx]

        def enqueue(next_idx: int, next_mask: int) -> None:
            state = (next_idx, next_mask)
            if state not in visited:
                visited.add(state)
                queue.append(state)

        if c_kind == "lit":
            enqueue(c_idx + 1, step_parent(mask, c_lit))
        elif c_kind == "star":
            enqueue(c_idx + 1, mask)
            for ch in non_slash_alphabet:
                enqueue(c_idx, step_parent(mask, ch))
        else:
            enqueue(c_idx + 1, mask)
            for ch in full_alphabet:
                enqueue(c_idx, step_parent(mask, ch))
    return True


_BACKREF_OR_LOOKBEHIND = re.compile(r"\\[1-9]|\\k<|\(\?<[=!]")
_BRACE_QUANTIFIER_BODY = re.compile(r"^\d+(?:,\d*)?$")
_safe_regex_cache: dict[str, re.Pattern[str] | None] = {}
MAX_BOUNDED_QUANTIFIER = 1000
MAX_SEQUENTIAL_UNBOUNDED_QUANTIFIERS = 3


def is_safe_regex_pattern(pattern: str) -> bool:
    """Stack-based static ReDoS validator rejecting backreferences, lookbehinds, nested/quantified lookaheads, huge quantifiers, and nested/overlapping quantifiers."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_SAFE_REGEX_LENGTH:
        return False
    if _BACKREF_OR_LOOKBEHIND.search(pattern):
        return False

    group_stack: list[dict[str, bool]] = []
    in_char_class = False
    consecutive_quantifier = False
    unbounded_quantifier_count = 0
    prev_atom_signature = ""
    prev_atom_quantified = False
    current_atom_signature = ""
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            next_ch = pattern[i + 1] if i + 1 < n else ""
            current_atom_signature = f"\\{next_ch}"
            i += 2
            consecutive_quantifier = False
            continue
        if in_char_class:
            current_atom_signature += ch
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            current_atom_signature = "["
            consecutive_quantifier = False
            i += 1
            continue
        if ch == "(":
            is_lookahead = i + 2 < n and pattern[i + 1] == "?" and pattern[i + 2] in ("=", "!")
            if is_lookahead and any(g["is_lookahead"] for g in group_stack):
                return False
            group_stack.append({"has_quantifier": False, "has_alternation": False, "is_lookahead": is_lookahead})
            consecutive_quantifier = False
            prev_atom_quantified = False
            prev_atom_signature = ""
            current_atom_signature = "("
            i += 1
            continue
        if ch == "|":
            if group_stack:
                group_stack[-1]["has_alternation"] = True
            consecutive_quantifier = False
            prev_atom_quantified = False
            prev_atom_signature = ""
            current_atom_signature = ""
            i += 1
            continue
        if ch == ")":
            popped = group_stack.pop() if group_stack else None
            nxt = pattern[i + 1] if i + 1 < n else ""
            quantified = nxt in ("+", "*", "{")
            if popped and quantified and (popped["is_lookahead"] or popped["has_quantifier"] or popped["has_alternation"]):
                return False
            if popped and group_stack:
                parent = group_stack[-1]
                if popped["has_quantifier"] or quantified:
                    parent["has_quantifier"] = True
                if popped["has_alternation"]:
                    parent["has_alternation"] = True
                if popped["is_lookahead"]:
                    parent["has_quantifier"] = True
            consecutive_quantifier = False
            prev_atom_quantified = False
            prev_atom_signature = ""
            current_atom_signature = ")"
            i += 1
            continue
        if ch in ("+", "*", "{"):
            if consecutive_quantifier:
                return False
            is_unbounded = ch in ("+", "*")
            if ch == "{":
                close_idx = pattern.find("}", i + 1)
                if close_idx == -1:
                    return False
                body = pattern[i + 1 : close_idx]
                if not _BRACE_QUANTIFIER_BODY.match(body):
                    return False
                parts = body.split(",", 1)
                min_val = int(parts[0])
                if min_val > MAX_BOUNDED_QUANTIFIER:
                    return False
                if len(parts) == 2:
                    if parts[1] == "":
                        is_unbounded = True
                    else:
                        max_val = int(parts[1])
                        if max_val > MAX_BOUNDED_QUANTIFIER or max_val < min_val:
                            return False
                i = close_idx
            if is_unbounded:
                unbounded_quantifier_count += 1
                if prev_atom_quantified and (
                    current_atom_signature == prev_atom_signature
                    or current_atom_signature == "."
                    or prev_atom_signature == "."
                ):
                    return False
                if unbounded_quantifier_count > MAX_SEQUENTIAL_UNBOUNDED_QUANTIFIERS and prev_atom_quantified:
                    return False
                prev_atom_quantified = True
                prev_atom_signature = current_atom_signature
            if group_stack:
                group_stack[-1]["has_quantifier"] = True
            consecutive_quantifier = True
            i += 1
            continue
        if ch == "?":
            consecutive_quantifier = False
            i += 1
            continue
        nxt = pattern[i + 1] if i + 1 < n else ""
        if prev_atom_quantified and current_atom_signature != "" and nxt not in ("+", "*", "{"):
            prev_atom_quantified = False
            prev_atom_signature = ""
        current_atom_signature = ch
        consecutive_quantifier = False
        i += 1

    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


def compile_safe_regex(pattern: str) -> re.Pattern[str] | None:
    if pattern in _safe_regex_cache:
        return _safe_regex_cache[pattern]
    compiled: re.Pattern[str] | None = None
    if is_safe_regex_pattern(pattern):
        try:
            compiled = re.compile(pattern)
        except re.error:
            compiled = None
    if len(_safe_regex_cache) >= 256:
        _safe_regex_cache.clear()
    _safe_regex_cache[pattern] = compiled
    return compiled


def _get_by_path(root: Any, path: str) -> Any:
    parts = path.split(".")
    current: Any = root
    for part in parts:
        if not part or part in FORBIDDEN_PATH_KEYS:
            return UNDEFINED
        if current is None or current is UNDEFINED:
            return UNDEFINED
        if isinstance(current, Mapping):
            if part not in current:
                return UNDEFINED
            current = current[part]
        elif hasattr(current, "to_dict") and callable(current.to_dict):
            d = current.to_dict()
            if part not in d:
                return UNDEFINED
            current = d[part]
        else:
            return UNDEFINED
    return current


def _strict_eq(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return a == b


def evaluate_declarative_condition(condition: DeclarativeCondition, request: AuthorizationRequest) -> bool:
    root: dict[str, Any] = {
        "input": request.proposed_input,
        "proposedInput": request.proposed_input,
        "context": request.context,
        "scope": request.scope,
        "subject": request.subject.to_dict(),
        "resource": request.resource.to_dict(),
        "purpose": request.purpose,
        "operation": request.operation,
    }
    actual = _get_by_path(root, str(condition.get("field", "")))
    op = condition.get("op")
    expected = condition.get("value", UNDEFINED)

    if op == "eq":
        return actual is not UNDEFINED and _strict_eq(actual, expected)
    if op == "neq":
        return actual is not UNDEFINED and not _strict_eq(actual, expected)
    if op == "prefix":
        return isinstance(actual, str) and isinstance(expected, str) and actual.startswith(expected)
    if op == "in":
        return actual is not UNDEFINED and isinstance(expected, list) and any(_strict_eq(actual, item) for item in expected)
    if op == "not_in":
        return actual is not UNDEFINED and isinstance(expected, list) and not any(_strict_eq(actual, item) for item in expected)
    if op == "regex":
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        compiled = compile_safe_regex(expected)
        return bool(compiled.search(actual)) if compiled is not None else False
    if op == "lte":
        return _is_finite_number(actual) and _is_finite_number(expected) and actual <= expected
    if op == "gte":
        return _is_finite_number(actual) and _is_finite_number(expected) and actual >= expected
    if op == "lt":
        return _is_finite_number(actual) and _is_finite_number(expected) and actual < expected
    if op == "gt":
        return _is_finite_number(actual) and _is_finite_number(expected) and actual > expected
    if op == "contains":
        if isinstance(actual, list):
            return any(_strict_eq(item, expected) for item in actual)
        if isinstance(actual, str) and isinstance(expected, str):
            return expected in actual
        return False
    if op == "absent":
        if expected is not UNDEFINED:
            if actual is UNDEFINED or actual is None:
                return True
            return isinstance(actual, list) and not any(_strict_eq(item, expected) for item in actual)
        return actual is UNDEFINED or actual is None
    if op == "present":
        if expected is not UNDEFINED:
            return isinstance(actual, list) and any(_strict_eq(item, expected) for item in actual)
        return actual is not UNDEFINED and actual is not None
    return False


def _evaluate_condition(condition: Condition, request: AuthorizationRequest) -> bool:
    if callable(condition):
        return bool(condition(request))
    return evaluate_declarative_condition(condition, request)


_FORMAT_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_FORMAT_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_FORMAT_URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_FORMAT_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")


def _validate_format(fmt: str, value: str) -> bool:
    if fmt == "email":
        return bool(_FORMAT_EMAIL_RE.match(value))
    if fmt == "uuid":
        return bool(_FORMAT_UUID_RE.match(value))
    if fmt == "uri":
        return bool(_FORMAT_URI_SCHEME_RE.match(value)) and not any(ch.isspace() for ch in value)
    if fmt == "date-time":
        return bool(_FORMAT_DATETIME_RE.match(value)) and math.isfinite(parse_timestamp_ms(value))
    return True


def validate_schema(value: Any, schema: JsonSchema, path: str = "$", depth: int = 0) -> list[str]:
    if depth > MAX_SCHEMA_DEPTH:
        return [f"{path}: max schema depth exceeded"]
    errors: list[str] = []
    if isinstance(schema.get("allOf"), list):
        for sub in schema["allOf"]:
            errors.extend(validate_schema(value, sub, path, depth + 1))
    if isinstance(schema.get("not"), dict):
        if len(validate_schema(value, schema["not"], path, depth + 1)) == 0:
            errors.append(f"{path}: must not match negated schema")
    if isinstance(schema.get("oneOf"), list):
        matches = sum(1 for sub in schema["oneOf"] if len(validate_schema(value, sub, path, depth + 1)) == 0)
        if matches != 1:
            errors.append(f"{path}: must match exactly one schema in oneOf")
    if isinstance(schema.get("anyOf"), list):
        if not any(len(validate_schema(value, sub, path, depth + 1)) == 0 for sub in schema["anyOf"]):
            errors.append(f"{path}: must match at least one schema in anyOf")
    if "const" in schema:
        try:
            if canonical_json(value) != canonical_json(schema["const"]):
                errors.append(f"{path}: value does not match const")
        except Exception:
            if not _strict_eq(value, schema["const"]):
                errors.append(f"{path}: value does not match const")
    if isinstance(schema.get("enum"), list):
        if not any(_strict_eq(value, item) for item in schema["enum"]):
            errors.append(f"{path}: value not in enum")

    schema_type = schema.get("type")
    if isinstance(value, list):
        actual = "array"
    elif value is None:
        actual = "null"
    elif isinstance(value, bool):
        actual = "boolean"
    elif isinstance(value, (int, float)):
        actual = "number"
    elif isinstance(value, str):
        actual = "string"
    elif isinstance(value, dict):
        actual = "object"
    else:
        actual = type(value).__name__

    def _check_single_type(t: str) -> bool:
        if t == "number":
            return actual == "number" and _is_finite_number(value)
        if t == "integer":
            return actual == "number" and _is_int_strict(value)
        return t == actual

    if isinstance(schema_type, list):
        allowed_types = [t for t in schema_type if isinstance(t, str)]
        if allowed_types and not any(_check_single_type(t) for t in allowed_types):
            errors.append(f"{path}: expected one of [{', '.join(allowed_types)}], got {actual}")
    elif isinstance(schema_type, str):
        if schema_type == "number":
            if actual != "number" or not _is_finite_number(value):
                errors.append(f"{path}: expected finite number, got {value if actual == 'number' else actual}")
        elif schema_type == "integer":
            if actual != "number" or not _is_int_strict(value):
                errors.append(f"{path}: expected integer, got {actual}")
        elif schema_type != actual:
            errors.append(f"{path}: expected {schema_type}, got {actual}")

    if isinstance(value, str):
        min_len = schema.get("minLength")
        if _is_finite_number(min_len) and len(value) < min_len:
            errors.append(f"{path}: minLength {min_len}")
        max_len = schema.get("maxLength")
        if _is_finite_number(max_len) and len(value) > max_len:
            errors.append(f"{path}: maxLength {max_len}")
        pat = schema.get("pattern")
        if isinstance(pat, str):
            compiled = compile_safe_regex(pat)
            if compiled is None:
                errors.append(f"{path}: invalid pattern")
            elif not compiled.search(value):
                errors.append(f"{path}: pattern mismatch")
        fmt = schema.get("format")
        if isinstance(fmt, str) and fmt in ("email", "uuid", "uri", "date-time"):
            if not _validate_format(fmt, value):
                errors.append(f"{path}: invalid format {fmt}")

    if _is_finite_number(value):
        minimum = schema.get("minimum")
        if _is_finite_number(minimum) and value < minimum:
            errors.append(f"{path}: minimum {minimum}")
        maximum = schema.get("maximum")
        if _is_finite_number(maximum) and value > maximum:
            errors.append(f"{path}: maximum {maximum}")
        exc_min = schema.get("exclusiveMinimum")
        if _is_finite_number(exc_min) and value <= exc_min:
            errors.append(f"{path}: exclusiveMinimum {exc_min}")
        exc_max = schema.get("exclusiveMaximum")
        if _is_finite_number(exc_max) and value >= exc_max:
            errors.append(f"{path}: exclusiveMaximum {exc_max}")
        mult = schema.get("multipleOf")
        if _is_finite_number(mult) and mult > 0:
            rem = abs(value % mult)
            eps = 1e-9
            if rem > eps and abs(rem - mult) > eps:
                errors.append(f"{path}: multipleOf {mult}")

    if isinstance(value, dict):
        keys = list(value.keys())
        min_props = schema.get("minProperties")
        if _is_finite_number(min_props) and len(keys) < min_props:
            errors.append(f"{path}: minProperties {min_props}")
        max_props = schema.get("maxProperties")
        if _is_finite_number(max_props) and len(keys) > max_props:
            errors.append(f"{path}: maxProperties {max_props}")
        if isinstance(schema.get("required"), list):
            for key in schema["required"]:
                if key not in value:
                    errors.append(f"{path}.{key}: required")
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        for key, child in props.items():
            if key in value:
                errors.extend(validate_schema(value[key], child, f"{path}.{key}", depth + 1))
        add_props = schema.get("additionalProperties")
        if add_props is False:
            for key in keys:
                if key not in props:
                    errors.append(f"{path}.{key}: additional property not allowed")
        elif isinstance(add_props, dict):
            for key in keys:
                if key not in props:
                    errors.extend(validate_schema(value[key], add_props, f"{path}.{key}", depth + 1))

    if isinstance(value, list):
        min_items = schema.get("minItems")
        if _is_finite_number(min_items) and len(value) < min_items:
            errors.append(f"{path}: minItems {min_items}")
        max_items = schema.get("maxItems")
        if _is_finite_number(max_items) and len(value) > max_items:
            errors.append(f"{path}: maxItems {max_items}")
        if schema.get("uniqueItems") is True:
            seen_items: set[str] = set()
            for idx, item in enumerate(value):
                sig = canonical_json(item)
                if sig in seen_items:
                    errors.append(f"{path}[{idx}]: duplicate item not allowed")
                    break
                seen_items.add(sig)
        if isinstance(schema.get("items"), dict):
            for idx, item in enumerate(value):
                errors.extend(validate_schema(item, schema["items"], f"{path}[{idx}]", depth + 1))
    return errors


def _obligations_of(policies: Sequence[Policy]) -> list[Obligation]:
    out: list[Obligation] = []
    for p in policies:
        if p.obligations:
            out.extend(p.obligations)
    return out


def _receipt_actor(subj: Subject | None) -> ActorRef:
    if subj is None or not subj.authenticated:
        return ActorRef(id="anonymous", type="anonymous")
    return ActorRef(id=subj.id, type=subj.type)


def _resource_refs_for(operation: Operation, capability_id: str, input_value: Any) -> list[ResourceRef]:
    if operation == "move":
        if isinstance(input_value, Mapping) and isinstance(input_value.get("id"), str) and isinstance(input_value.get("toType"), str):
            return [ResourceRef(id=input_value["id"]), ResourceRef(id=input_value["toType"])]
        return [ResourceRef(id=capability_id)]
    if operation in ("update", "delete"):
        if isinstance(input_value, Mapping) and isinstance(input_value.get("id"), str):
            return [ResourceRef(id=input_value["id"])]
        return [ResourceRef(id=capability_id)]
    return [ResourceRef(id=capability_id)]


def _set_bounded(od: OrderedDict[Any, Any], key: Any, value: Any, max_size: int) -> None:
    if key in od:
        del od[key]
    od[key] = value
    while len(od) > max_size:
        od.popitem(last=False)


def _add_bounded(od: OrderedDict[Any, None], value: Any, max_size: int) -> None:
    if value in od:
        del od[value]
    od[value] = None
    while len(od) > max_size:
        od.popitem(last=False)


# ---------------------------------------------------------------------------
# PolicyStore
# ---------------------------------------------------------------------------


class PolicyStore:
    def __init__(self) -> None:
        self._rules: list[Policy] = []
        self._revision: int = 0
        self._max_custom_priority: int | None = None
        self._change_listeners: list[Callable[[], None]] = []
        self._mutation_listeners: list[Callable[[dict[str, Any]], None]] = []

    def _notify(self) -> None:
        for listener in list(self._change_listeners):
            listener()

    def _notify_mutation(self, event: dict[str, Any]) -> None:
        for listener in list(self._mutation_listeners):
            listener(event)

    def _sort_rules(self) -> None:
        self._rules.sort(key=lambda r: r.priority, reverse=True)

    def _normalize_policy(self, policy: Policy, *, allow_system: bool = False) -> Policy:
        is_allowed_system = bool(allow_system) or policy.effect == "escalate"
        if is_allowed_system:
            sanitized = policy
        else:
            sanitized = Policy.from_input(policy)
            sanitized.system = None
        if (
            self._max_custom_priority is not None
            and not is_allowed_system
            and sanitized.priority > self._max_custom_priority
        ):
            raise ValueError(
                f"GB_POLICY_PRIORITY_RESERVED:Priority {sanitized.priority} exceeds maxCustomPolicyPriority {self._max_custom_priority}"
            )
        return sanitized

    def on_change(self, listener: Callable[[], None]) -> Callable[[], None]:
        self._change_listeners.append(listener)

        def _unsub() -> None:
            if listener in self._change_listeners:
                self._change_listeners.remove(listener)

        return _unsub

    def on_mutation(self, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        self._mutation_listeners.append(listener)

        def _unsub() -> None:
            if listener in self._mutation_listeners:
                self._mutation_listeners.remove(listener)

        return _unsub

    def set_max_custom_priority(self, max_priority: int | None) -> None:
        self._max_custom_priority = max_priority

    def set_revision(self, revision: int) -> None:
        if _is_int_strict(revision) and revision >= 0:
            self._revision = max(self._revision, int(revision))

    def bump_revision(self) -> None:
        self._revision += 1
        self._notify()

    def allow(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        data = policy if policy is not None else kwargs
        pol = Policy.from_input(data, effect="allow")
        pol.system = None
        self.replace(pol)

    def deny(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        data = policy if policy is not None else kwargs
        pol = Policy.from_input(data, effect="deny")
        pol.system = None
        self.replace(pol)

    def register_system_policy(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        """Register a host/system policy exempt from max_custom_policy_priority clamping."""
        data = policy if policy is not None else kwargs
        pol = Policy.from_input(data)
        pol.system = True
        self.replace(pol, allow_system=True)

    def guardrail(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        raw: dict[str, Any]
        if isinstance(policy, Policy):
            raw = {
                "id": policy.id,
                "principal": policy.principal,
                "operation": policy.operation,
                "resource": policy.resource,
                "scope": policy.scope,
                "conditions": policy.conditions,
                "obligations": policy.obligations,
                "priority": policy.priority,
                "expires_at": policy.expires_at,
                "valid_during": policy.valid_during,
                "version": policy.version,
                "system": policy.system,
            }
        elif policy is not None:
            raw = dict(policy)
        else:
            raw = dict(kwargs)
        priority = int(raw.get("priority", 50))
        raw["priority"] = priority
        if raw.get("system") is None:
            raw["system"] = priority >= 50
        self.replace(Policy.from_input(raw, effect="escalate"), allow_system=True)

    def remove(self, policy_id: str) -> bool:
        before = len(self._rules)
        self._rules = [rule for rule in self._rules if rule.id != policy_id]
        if len(self._rules) == before:
            return False
        self._revision += 1
        self._notify_mutation({"type": "remove", "policy_id": policy_id})
        self._notify()
        return True

    def replace(self, policy: Policy | Mapping[str, Any], *, allow_system: bool = False) -> None:
        normalized = self._normalize_policy(Policy.from_input(policy), allow_system=allow_system)
        idx = next((i for i, r in enumerate(self._rules) if r.id == normalized.id), -1)
        if idx == -1:
            self._rules.append(normalized)
        else:
            self._rules[idx] = normalized
        self._sort_rules()
        self._revision += 1
        self._notify_mutation({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
        self._notify()

    def batch(self, operations: Sequence[Mapping[str, Any]]) -> None:
        """Apply multiple policy mutations with a single sort, revision bump, and change notification."""
        if not operations:
            return
        by_id: dict[str, Policy] = {r.id: r for r in self._rules}
        mutations: list[dict[str, Any]] = []
        for op in operations:
            op_type = op.get("type")
            if op_type == "remove":
                pid = str(op["id"])
                if pid in by_id:
                    del by_id[pid]
                    mutations.append({"type": "remove", "policy_id": pid})
            elif op_type == "allow":
                pol = Policy.from_input(op["input"], effect="allow")
                pol.system = None
                normalized = self._normalize_policy(pol)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
            elif op_type == "deny":
                pol = Policy.from_input(op["input"], effect="deny")
                pol.system = None
                normalized = self._normalize_policy(pol)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
            elif op_type == "guardrail":
                raw_in = op["input"]
                raw = dict(raw_in) if isinstance(raw_in, Mapping) else {
                    "id": raw_in.id,
                    "principal": raw_in.principal,
                    "operation": raw_in.operation,
                    "resource": raw_in.resource,
                    "scope": raw_in.scope,
                    "conditions": raw_in.conditions,
                    "obligations": raw_in.obligations,
                    "priority": raw_in.priority,
                    "expires_at": raw_in.expires_at,
                    "valid_during": raw_in.valid_during,
                    "version": raw_in.version,
                    "system": raw_in.system,
                }
                priority = int(raw.get("priority", 50))
                raw["priority"] = priority
                if raw.get("system") is None:
                    raw["system"] = priority >= 50
                normalized = self._normalize_policy(Policy.from_input(raw, effect="escalate"), allow_system=True)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
            elif op_type == "system":
                pol = Policy.from_input(op["policy"])
                pol.system = True
                normalized = self._normalize_policy(pol, allow_system=True)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
            elif op_type == "replace":
                allow_sys = bool(op.get("allow_system", op.get("allowSystem", False)))
                normalized = self._normalize_policy(Policy.from_input(op["policy"]), allow_system=allow_sys)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
        if not mutations:
            return
        self._rules = list(by_id.values())
        self._sort_rules()
        self._revision += 1
        for m in mutations:
            self._notify_mutation(m)
        self._notify()

    def load_snapshot(
        self,
        policies: Sequence[Policy],
        *,
        replace_existing: bool = False,
        min_revision: int | None = None,
        allow_system: bool = True,
    ) -> None:
        if replace_existing:
            self._rules = []
        by_id: dict[str, Policy] = {r.id: r for r in self._rules}
        for pol in policies:
            parsed = Policy.from_input(pol)
            normalized = self._normalize_policy(parsed, allow_system=allow_system and bool(parsed.system))
            by_id[normalized.id] = normalized
        self._rules = list(by_id.values())
        self._sort_rules()
        if min_revision is not None and _is_int_strict(min_revision) and int(min_revision) > self._revision:
            self._revision = int(min_revision)
        elif len(policies) > 0 or replace_existing:
            self._revision += 1
        self._notify()

    def list(self) -> list[Policy]:
        return [Policy.from_input(r) for r in self._rules]

    def version(self) -> str:
        return f"policy-{self._revision}"

    def matching(self, request: AuthorizationRequest | Mapping[str, Any], clock_now: datetime | None = None) -> list[Policy]:
        req = AuthorizationRequest.from_input(request)
        ctx_now = req.context.get("now")
        context_now = ctx_now if isinstance(ctx_now, datetime) else None
        now = clock_now or context_now or _utc_now()
        now_ms = float(dt_to_epoch_ms(now))

        if clock_now is not None and req.context.get("now") is not clock_now:
            eval_req = AuthorizationRequest(
                request_id=req.request_id,
                subject=req.subject,
                operation=req.operation,
                resource=req.resource,
                scope=req.scope,
                proposed_input=req.proposed_input,
                purpose=req.purpose,
                context={**req.context, "now": clock_now},
            )
        else:
            eval_req = req

        matched: list[Policy] = []
        for rule in self._rules:
            ops = rule.operation if isinstance(rule.operation, list) else [rule.operation]
            if req.operation not in ops:
                continue
            if isinstance(rule.resource.ids, list) and len(rule.resource.ids) > 0:
                resource_matches = any(matches_resource_pattern(pat, req.resource.id) for pat in rule.resource.ids)
            else:
                resource_matches = matches_resource_pattern(rule.resource.id, req.resource.id)
            if not resource_matches:
                continue
            if rule.resource.version is not None and req.resource.version is not None and rule.resource.version != req.resource.version:
                continue
            if not _matches_principal(rule.principal, req.subject):
                continue
            if not _matches_scope(rule.scope, req.scope):
                continue
            if rule.expires_at:
                exp_ms = parse_timestamp_ms(rule.expires_at)
                if not math.isfinite(exp_ms) or exp_ms <= now_ms:
                    continue
            if rule.valid_during:
                if rule.valid_during.starts_at:
                    start_ms = parse_timestamp_ms(rule.valid_during.starts_at)
                    if not math.isfinite(start_ms) or start_ms > now_ms:
                        continue
                if rule.valid_during.ends_at:
                    end_ms = parse_timestamp_ms(rule.valid_during.ends_at)
                    if not math.isfinite(end_ms) or end_ms <= now_ms:
                        continue
            if rule.conditions and not all(_evaluate_condition(cond, eval_req) for cond in rule.conditions):
                continue
            matched.append(rule)
        return matched


# ---------------------------------------------------------------------------
# Internal Helpers for Grantbound
# ---------------------------------------------------------------------------


def _default_approver_policy(ctx: ApproverContext) -> bool:
    return ctx.approver.authenticated and (
        (ctx.approver.id == ctx.subject.id and ctx.approver.type == "user")
        or (ctx.subject.type == "agent" and ctx.approver.type == "user")
    )


def _clone_subject(s: Subject) -> Subject:
    return Subject(id=s.id, type=s.type, authenticated=s.authenticated, attributes=dict(s.attributes))


def _clone_delegation(grant: DelegationGrant) -> DelegationGrant:
    return DelegationGrant(
        id=grant.id,
        from_subject=_clone_subject(grant.from_subject),
        to_subject=_clone_subject(grant.to_subject),
        capability=grant.capability,
        operations=list(grant.operations),
        scope=copy.deepcopy(grant.scope) if grant.scope is not None else None,
        purpose=grant.purpose,
        expires_at=grant.expires_at,
        parent_grant_id=grant.parent_grant_id,
        max_depth=grant.max_depth,
        obligations=copy.deepcopy(grant.obligations) if grant.obligations is not None else None,
    )


def _delegation_structurally_matches(stored: DelegationGrant, candidate: DelegationGrant) -> bool:
    if stored is candidate:
        return True
    if (
        stored.id != candidate.id
        or stored.from_subject.id != candidate.from_subject.id
        or stored.from_subject.type != candidate.from_subject.type
        or stored.from_subject.authenticated != candidate.from_subject.authenticated
        or stored.to_subject.id != candidate.to_subject.id
        or stored.to_subject.type != candidate.to_subject.type
        or stored.capability != candidate.capability
        or stored.expires_at != candidate.expires_at
        or stored.parent_grant_id != candidate.parent_grant_id
        or (stored.max_depth or 0) != (candidate.max_depth or 0)
        or stored.purpose != candidate.purpose
    ):
        return False
    if not isinstance(candidate.operations, list) or len(stored.operations) != len(candidate.operations):
        return False
    if sorted(stored.operations) != sorted(candidate.operations):
        return False
    if canonical_json(stored.scope) != canonical_json(candidate.scope):
        return False
    if canonical_json(stored.obligations) != canonical_json(candidate.obligations):
        return False
    return True


def _apply_delete_defaults(res: Resource) -> Resource:
    if isinstance(res, Capability) and res.operation == "delete":
        return copy.copy(res)
    return res


@dataclass
class _PreparedEntry:
    decision: Decision
    subject_id: str
    capability_id: str
    operation: Operation
    input_hash: str
    base_input_hash: str
    expires_at: int


@dataclass
class _ActiveSubscription:
    subject: Subject
    resource: str
    events: list[str]
    context: RequestContext
    decision: Decision
    scope: Scope | None = None
    event_callbacks: list[Callable[[ResourceEvent], None]] = field(default_factory=list)
    access_removed_callbacks: list[Callable[[ResourceEvent], None]] = field(default_factory=list)
    closed: bool = False


@dataclass
class _ActionTokenEntry:
    capability: str
    subject_id: str
    policy_version: str
    audience: str
    expires_at: int


@dataclass
class _IdempotencyEntry:
    input_hash: str | None
    receipt: Receipt
    result: Any = None


@dataclass
class _InFlightIdempotency:
    input_hash: str
    task: asyncio.Task[ExecuteWithResult]


# ---------------------------------------------------------------------------
# Grantbound Runtime
# ---------------------------------------------------------------------------


class Grantbound:
    def __init__(
        self,
        receipts: ReceiptSink | None = None,
        *,
        registry: Sequence[Resource] | None = None,
        persistence: GrantboundPersistence | None = None,
        clock: Clock | None = None,
        nonce: NonceProvider | None = None,
        confirmation_key: str | None = None,
        write_denied_receipts: WriteDeniedReceipts = True,
        summarize_result: Callable[[ResultSummaryContext], Any] | None = None,
        approver_policy: ApproverPolicy | None = None,
        strict_delegation: bool = True,
        deny_overrides: bool = True,
        require_action_token: bool = False,
        validate_outputs: bool = False,
        resolve_subject: Callable[[str], Subject | None] | None = None,
        hash_chain_receipts: bool = True,
        sign_receipt: Callable[[Receipt], Union[str, Awaitable[str]]] | None = None,
        max_custom_policy_priority: int | None = None,
        persist_policies: bool = True,
    ) -> None:
        self.policy = PolicyStore()
        self._persistence = persistence
        self._persistent_receipt_sink: PersistentReceiptSink | None = None
        if receipts is not None:
            self.receipts: ReceiptSink = receipts
        elif persistence is not None:
            self._persistent_receipt_sink = PersistentReceiptSink(persistence, hash_chain=hash_chain_receipts)
            self.receipts = self._persistent_receipt_sink
        else:
            self.receipts = MemoryReceiptSink(hash_chain=hash_chain_receipts)

        self._clock: Clock = clock or _utc_now
        self._nonce: NonceProvider = nonce or (lambda: str(uuid.uuid4()))

        if confirmation_key is not None and len(confirmation_key) == 0:
            raise ValueError("GB_INVALID_CONFIG:EMPTY_CONFIRMATION_KEY")
        if persistence is not None and confirmation_key is None:
            logger.warning(
                "Grantbound: persistence is configured without an explicit confirmation_key; using an ephemeral per-process key. Set confirmation_key for cross-restart confirmation verification."
            )
        self._confirmation_key: str = confirmation_key if confirmation_key is not None else secrets.token_hex(32)
        self._write_denied_receipts: WriteDeniedReceipts = write_denied_receipts
        self._summarize_result: Callable[[ResultSummaryContext], Any] = summarize_result or default_summarize_result
        self._approver_policy: ApproverPolicy = approver_policy or _default_approver_policy
        self._strict_delegation: bool = strict_delegation
        self._deny_overrides: bool = deny_overrides
        self._require_action_token: bool = require_action_token
        self._validate_outputs: bool = validate_outputs
        self._resolve_subject = resolve_subject
        self._sign_receipt = sign_receipt

        self._resources: dict[str, Resource] = {}
        self._capabilities: dict[str, Capability] = {}
        self._code_registered_resource_ids: set[str] = set()
        self._delegations: dict[str, DelegationGrant] = {}
        self._prepared: OrderedDict[str, _PreparedEntry] = OrderedDict()
        self._prepared_by_hash: OrderedDict[str, str] = OrderedDict()
        self._consumed_prepared_ids: OrderedDict[str, None] = OrderedDict()
        self._consumed_prepared_hashes: OrderedDict[str, None] = OrderedDict()
        self._consumed_approval_jtis: OrderedDict[str, None] = OrderedDict()
        self._subscriptions: dict[str, list[_ActiveSubscription]] = {}
        self._view_listeners: list[Callable[[ViewInvalidationEvent], None]] = []
        self._action_tokens: OrderedDict[str, _ActionTokenEntry] = OrderedDict()
        self._in_flight_action_tokens: set[str] = set()
        self._idempotency: OrderedDict[str, _IdempotencyEntry] = OrderedDict()
        self._in_flight_idempotency: dict[str, _InFlightIdempotency] = {}
        self._rate_limit_windows: OrderedDict[str, list[int]] = OrderedDict()
        self._budget_spent: OrderedDict[str, tuple[int, int]] = OrderedDict()
        self._reversed_receipts: set[str] = set()
        self._pending_persistence_tasks: set[asyncio.Task[Any]] = set()
        self._deferred_persistence_coros: list[tuple[Callable[[], Awaitable[Any]], str]] = []
        self._persistence_errors: list[Exception] = []
        self._hydrated_once: bool = False

        if max_custom_policy_priority is not None:
            self.policy.set_max_custom_priority(max_custom_policy_priority)

        if persist_policies and persistence is not None:
            persist = persistence

            def _on_policy_mutation(ev: dict[str, Any]) -> None:
                if ev["type"] == "upsert" and ev.get("policy") is not None and hasattr(persist, "save_policy"):
                    pol: Policy = ev["policy"]
                    if not any(callable(c) for c in (pol.conditions or [])):
                        self._track_persistence(lambda p=pol: persist.save_policy(p), "save_policy")
                    else:
                        logger.warning(
                            "Grantbound: skipping persistence for policy '%s' because it contains non-serializable function conditions; use declarative conditions for durable persistence.",
                            pol.id,
                        )
                elif ev["type"] == "remove" and hasattr(persist, "delete_policy"):
                    pid: str = ev["policy_id"]
                    self._track_persistence(lambda i=pid: persist.delete_policy(i), "delete_policy")

            self.policy.on_mutation(_on_policy_mutation)

        self.policy.on_change(
            lambda: self._emit_view_invalidation(
                ViewInvalidationEvent(
                    type="policy_changed",
                    policy_version=self.policy.version(),
                    at=to_iso_ms(self._clock()),
                )
            )
        )

        for item in registry or ():
            self.register(item)

    def _record_persistence_error(self, exc: Exception, label: str) -> None:
        self._persistence_errors.append(exc)
        if len(self._persistence_errors) > 64:
            self._persistence_errors.pop(0)
        logger.error("Grantbound persistence %s failed: %s", label, exc)

    def _track_persistence(self, factory: Callable[[], Awaitable[Any]], label: str) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._deferred_persistence_coros.append((factory, label))
            return

        async def _runner() -> None:
            try:
                await factory()
            except Exception as exc:
                self._record_persistence_error(exc, label)

        task = loop.create_task(_runner())
        self._pending_persistence_tasks.add(task)
        task.add_done_callback(self._pending_persistence_tasks.discard)

    async def flush_persistence(self, *, throw_on_error: bool = False) -> None:
        """Wait for all background persistence writes (save_resource, delete_resource, save_policy, delete_policy, scrub_receipts_for_resource) to settle."""
        while self._deferred_persistence_coros or self._pending_persistence_tasks:
            if self._deferred_persistence_coros:
                batch = list(self._deferred_persistence_coros)
                self._deferred_persistence_coros.clear()
                for factory, label in batch:
                    try:
                        await factory()
                    except Exception as exc:
                        self._record_persistence_error(exc, label)
            if self._pending_persistence_tasks:
                await asyncio.gather(*list(self._pending_persistence_tasks), return_exceptions=True)
        if throw_on_error and self._persistence_errors:
            err = self._persistence_errors.pop(0)
            self._persistence_errors.clear()
            raise err

    def _emit_view_invalidation(self, event: ViewInvalidationEvent) -> None:
        self._reauthorize_subscriptions()
        for listener in list(self._view_listeners):
            listener(event)

    def _reauthorize_subscriptions(self) -> None:
        for resource_id, subs in list(self._subscriptions.items()):
            res = self._resources.get(resource_id)
            for sub in list(subs):
                if sub.closed:
                    if sub in subs:
                        subs.remove(sub)
                    continue
                next_decision = (
                    self._authorize_read_or_delegated_sync(sub.subject, res, sub.context, sub.scope)
                    if res is not None
                    else None
                )
                if next_decision is None or next_decision.effect != "allow":
                    self._revoke_subscription(sub, subs, resource_id)
                else:
                    sub.decision = next_decision
            if not subs and resource_id in self._subscriptions:
                del self._subscriptions[resource_id]

    def _revoke_subscription(self, sub: _ActiveSubscription, subs: list[_ActiveSubscription], resource_id: str) -> None:
        if sub.closed:
            return
        sub.closed = True
        if sub in subs:
            subs.remove(sub)
        if not subs and resource_id in self._subscriptions:
            del self._subscriptions[resource_id]
        removed_event = ResourceEvent(resource=ResourceRef(id=resource_id), type="access_removed")
        callbacks = list(sub.access_removed_callbacks)
        sub.event_callbacks.clear()
        sub.access_removed_callbacks.clear()
        for cb in callbacks:
            cb(removed_event)

    def _prune_expired_action_tokens(self) -> None:
        if len(self._action_tokens) <= 512:
            return
        now_ms = dt_to_epoch_ms(self._clock())
        for tok, entry in list(self._action_tokens.items()):
            if entry.expires_at <= now_ms:
                del self._action_tokens[tok]

    def _prune_expired_prepared(self) -> None:
        if len(self._prepared) < MAX_PREPARED_ENTRIES:
            return
        now_ms = dt_to_epoch_ms(self._clock())
        for pid, entry in list(self._prepared.items()):
            if entry.expires_at <= now_ms:
                del self._prepared[pid]
                if self._prepared_by_hash.get(entry.input_hash) == pid:
                    del self._prepared_by_hash[entry.input_hash]

    def _prune_expired_delegations(self) -> None:
        if len(self._delegations) <= 256:
            return
        now_ms = float(dt_to_epoch_ms(self._clock()))
        for gid, grant in list(self._delegations.items()):
            exp_ms = parse_timestamp_ms(grant.expires_at)
            if not math.isfinite(exp_ms) or exp_ms <= now_ms:
                del self._delegations[gid]

    def subscribe_view(self, callback: Callable[[ViewInvalidationEvent], None]) -> Callable[[], None]:
        self._view_listeners.append(callback)

        def _unsub() -> None:
            if callback in self._view_listeners:
                self._view_listeners.remove(callback)

        return _unsub

    def verify_receipt_chain(self) -> ReceiptChainVerification:
        if hasattr(self.receipts, "verify_chain") and callable(self.receipts.verify_chain):
            return self.receipts.verify_chain()
        return verify_receipt_chain(self.receipts.all())

    async def hydrate(self, *, replace_policies: bool | None = None) -> None:
        if self._persistence is None:
            return
        await self.flush_persistence()
        resources, policies, delegations = await asyncio.gather(
            self._persistence.resources(),
            self._persistence.policies(),
            self._persistence.delegations(),
        )
        try:
            persisted_version: str | None = await self._persistence.policy_version()
        except Exception:
            persisted_version = None

        persisted_resource_ids = {r.id for r in resources}
        for rid in list(self._resources.keys()):
            if rid not in self._code_registered_resource_ids and rid not in persisted_resource_ids:
                self._resources.pop(rid, None)
                self._capabilities.pop(rid, None)
        for res in resources:
            if res.id not in self._resources or res.id not in self._code_registered_resource_ids:
                self._resources[res.id] = res

        min_revision: int | None = None
        if persisted_version:
            match = re.search(r"(\d+)$", persisted_version)
            if match:
                min_revision = int(match.group(1))
        should_replace_policies = replace_policies if replace_policies is not None else self._hydrated_once
        self.policy.load_snapshot(policies, min_revision=min_revision, replace_existing=should_replace_policies)
        self._delegations.clear()
        for grant in delegations:
            self._delegations[grant.id] = _clone_delegation(grant)
        if self._persistent_receipt_sink is not None:
            await self._persistent_receipt_sink.hydrate()
        self._hydrated_once = True

    def register(self, resource: Resource) -> None:
        registered = _apply_delete_defaults(resource)
        self._resources[registered.id] = registered
        self._code_registered_resource_ids.add(registered.id)
        if isinstance(registered, Capability) and registered.type == "capability" and registered.handler is not None:
            self._capabilities[registered.id] = registered
        if self._persistence is not None and hasattr(self._persistence, "save_resource"):
            persist = self._persistence
            self._track_persistence(lambda r=registered: persist.save_resource(r), "save_resource")
        self._emit_view_invalidation(
            ViewInvalidationEvent(
                type="resource_changed",
                policy_version=self.policy.version(),
                resource_id=registered.id,
                at=to_iso_ms(self._clock()),
            )
        )

    def unregister(self, resource_id: str) -> bool:
        existed = resource_id in self._resources
        self._resources.pop(resource_id, None)
        self._capabilities.pop(resource_id, None)
        self._code_registered_resource_ids.discard(resource_id)
        if existed:
            if self._persistence is not None and hasattr(self._persistence, "delete_resource"):
                persist = self._persistence
                self._track_persistence(lambda rid=resource_id: persist.delete_resource(rid), "delete_resource")
            self._emit_view_invalidation(
                ViewInvalidationEvent(
                    type="resource_changed",
                    policy_version=self.policy.version(),
                    resource_id=resource_id,
                    at=to_iso_ms(self._clock()),
                )
            )
        return existed

    def get_resource(self, resource_id: str) -> Resource | None:
        return self._resources.get(resource_id)

    def list_resources(self) -> list[Resource]:
        return list(self._resources.values())

    def list_capabilities(self) -> list[Capability]:
        return list(self._capabilities.values())

    def list_delegations(self, subject_id: str | None = None) -> list[DelegationGrant]:
        self._prune_expired_delegations()
        return [
            _clone_delegation(g)
            for g in self._delegations.values()
            if self._is_delegation_chain_valid(g) and (subject_id is None or g.to_subject.id == subject_id)
        ]

    def scrub_for_resource(self, resource_id: str) -> list[Receipt]:
        for key, entry in list(self._idempotency.items()):
            if receipt_references_resource(entry.receipt, resource_id):
                self._idempotency[key] = _IdempotencyEntry(
                    input_hash=entry.input_hash,
                    receipt=strip_receipt_content(entry.receipt),
                )
        if self._persistent_receipt_sink is not None:
            return self._persistent_receipt_sink.scrub_for_resource(resource_id, self._track_persistence)
        if self._persistence is not None:
            persist = self._persistence
            self._track_persistence(lambda rid=resource_id: persist.scrub_receipts_for_resource(rid), "scrub_receipts_for_resource")
        if hasattr(self.receipts, "scrub_for_resource") and callable(self.receipts.scrub_for_resource):
            return self.receipts.scrub_for_resource(resource_id)
        return scrub_receipts_for_resource(self.receipts.all(), resource_id)

    def confirmation_hash(
        self,
        capability_id: str,
        input_value: Any,
        operation: Operation | None = None,
        binding: Mapping[str, Any] | None = None,
        *,
        subject_id: str | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
        request_id: str | None = None,
    ) -> str:
        cap = self._capabilities.get(capability_id)
        sid = subject_id if subject_id is not None else (binding.get("subjectId", binding.get("subject_id")) if binding else None)
        sc = scope if scope is not None else (binding.get("scope") if binding else None)
        purp = purpose if purpose is not None else (binding.get("purpose") if binding else None)
        rid = request_id if request_id is not None else (binding.get("requestId", binding.get("request_id")) if binding else None)
        payload: dict[str, Any] = {
            "capability": capability_id,
            "operation": operation or (cap.operation if cap is not None else "execute"),
            "input": input_value,
            "policyVersion": self.policy.version(),
        }
        if sid is not None:
            payload["subjectId"] = sid
        if sc is not None:
            payload["scope"] = sc
        if purp is not None:
            payload["purpose"] = purp
        if rid is not None:
            payload["requestId"] = rid
        return canonical_confirmation_hash(payload, self._confirmation_key)

    def requires_confirmation(self, cap: Capability, decision: Decision) -> bool:
        return cap.confirmation != "none" or any(
            ob.get("type") in ("preview_changes", "human_review")
            or (ob.get("type") == "require_confirmation" and ob.get("mode") != "none")
            for ob in decision.obligations
        )

    def issue_approval_token(
        self,
        *,
        input_hash: str,
        subject_id: str,
        approver_id: str,
        request_id: str | None = None,
        expires_in_ms: int = DEFAULT_PREPARED_TTL_MS,
    ) -> str:
        payload: dict[str, Any] = {
            "v": 1,
            "jti": self._nonce(),
            "inputHash": input_hash,
            "subjectId": subject_id,
            "approverId": approver_id,
            "policyVersion": self.policy.version(),
            "expiresAt": dt_to_epoch_ms(self._clock()) + expires_in_ms,
        }
        if request_id is not None:
            payload["requestId"] = request_id
        encoded = _b64url_encode(canonical_json(payload).encode("utf-8"))
        sig = _b64url_encode(hmac.new(self._confirmation_key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest())
        return f"{encoded}.{sig}"

    def verify_approval_token(
        self,
        token: str,
        *,
        input_hash: str,
        subject_id: str,
        approver_id: str | None = None,
        request_id: str | None = None,
        consume: bool = True,
    ) -> ApprovalTokenVerification:
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return ApprovalTokenVerification(valid=False, reason="MALFORMED_TOKEN")
        encoded, sig = parts[0], parts[1]
        expected_sig = _b64url_encode(
            hmac.new(self._confirmation_key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
        )
        if not hashes_match(sig, expected_sig):
            return ApprovalTokenVerification(valid=False, reason="INVALID_SIGNATURE")
        try:
            payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
            if (
                not isinstance(payload, dict)
                or payload.get("v") != 1
                or not isinstance(payload.get("inputHash"), str)
                or not isinstance(payload.get("subjectId"), str)
                or not isinstance(payload.get("approverId"), str)
                or not _is_finite_number(payload.get("expiresAt"))
            ):
                return ApprovalTokenVerification(valid=False, reason="MALFORMED_PAYLOAD")
            if payload["expiresAt"] <= dt_to_epoch_ms(self._clock()):
                return ApprovalTokenVerification(valid=False, reason="TOKEN_EXPIRED")
            if payload.get("policyVersion") != self.policy.version():
                return ApprovalTokenVerification(valid=False, reason="POLICY_VERSION_MISMATCH")
            if not hashes_match(payload["inputHash"], input_hash):
                return ApprovalTokenVerification(valid=False, reason="INPUT_HASH_MISMATCH")
            if payload["subjectId"] != subject_id:
                return ApprovalTokenVerification(valid=False, reason="SUBJECT_MISMATCH")
            if approver_id is not None and payload["approverId"] != approver_id:
                return ApprovalTokenVerification(valid=False, reason="APPROVER_MISMATCH")
            payload_req_id = payload.get("requestId")
            if payload_req_id is not None or request_id is not None:
                if payload_req_id != request_id:
                    return ApprovalTokenVerification(valid=False, reason="REQUEST_ID_MISMATCH")
            raw_jti = payload.get("jti")
            token_id = raw_jti if isinstance(raw_jti, str) and len(raw_jti) > 0 else sig
            if token_id in self._consumed_approval_jtis:
                return ApprovalTokenVerification(valid=False, reason="TOKEN_ALREADY_USED")
            if consume:
                _add_bounded(self._consumed_approval_jtis, token_id, MAX_CONSUMED_PREPARED)
            return ApprovalTokenVerification(valid=True, approver_id=payload["approverId"])
        except Exception:
            return ApprovalTokenVerification(valid=False, reason="MALFORMED_PAYLOAD")

    def register_adapter(self, adapter: ResourceAdapter | ExecutionAdapter) -> None:
        if hasattr(adapter, "resource_id"):
            rid = adapter.resource_id
            res = self._resources.get(rid)
            if res is None:
                raise KeyError("GB_RESOURCE_NOT_FOUND")
            res.read = adapter.read
        elif hasattr(adapter, "capability_id"):
            cid = adapter.capability_id
            res = self._resources.get(cid)
            if res is None:
                raise KeyError("GB_RESOURCE_NOT_FOUND")
            if isinstance(res, Capability):
                res.handler = adapter.invoke
                self._capabilities[cid] = res
        else:
            raise ValueError("GB_RESOURCE_NOT_FOUND")

    def authorize_sync(
        self,
        request: AuthorizationRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Decision:
        req = AuthorizationRequest.from_input(request if request is not None else kwargs)
        request_id = req.request_id or self._nonce()
        if not is_known_operation(req.operation):
            return Decision(
                request_id=request_id,
                effect="deny",
                reason_code="UNKNOWN_OPERATION",
                matched_policies=[],
                obligations=[],
                policy_version=self.policy.version(),
            )
        resource_obj = self._resources.get(req.resource.id)
        ceiling = req.context.get("sensitivityCeiling", req.context.get("sensitivity_ceiling"))
        if resource_obj is not None and isinstance(ceiling, str) and ceiling in SENSITIVITY_RANK:
            if SENSITIVITY_RANK[resource_obj.sensitivity] > SENSITIVITY_RANK[ceiling]:  # type: ignore[index]
                return Decision(
                    request_id=request_id,
                    effect="deny",
                    reason_code="SENSITIVITY_CEILING_EXCEEDED",
                    matched_policies=[],
                    obligations=[],
                    policy_version=self.policy.version(),
                )

        raw_matched = self.policy.matching(req, self._clock())
        if req.subject.authenticated:
            matched = raw_matched
        else:
            matched = [
                rule
                for rule in raw_matched
                if rule.effect in ("deny", "escalate")
                or (
                    rule.principal.get("any") is True
                    and resource_obj is not None
                    and resource_obj.sensitivity == "public"
                )
            ]

        decision_rules = [rule for rule in matched if rule.effect in ("allow", "deny")]
        escalate_rules = [rule for rule in matched if rule.effect == "escalate"]

        if self._deny_overrides:
            deny_rules = [rule for rule in decision_rules if rule.effect == "deny"]
            if deny_rules:
                return Decision(
                    request_id=request_id,
                    effect="deny",
                    reason_code="EXPLICIT_DENY",
                    matched_policies=[rule.id for rule in deny_rules],
                    obligations=_obligations_of(deny_rules),
                    policy_version=self.policy.version(),
                    expires_at=next((rule.expires_at for rule in deny_rules if rule.expires_at), None),
                )

        priority = decision_rules[0].priority if decision_rules else None
        effective = [rule for rule in decision_rules if rule.priority == priority] if priority is not None else []
        denied = any(rule.effect == "deny" for rule in effective)
        allowed = any(rule.effect == "allow" for rule in effective)
        reason_code = (
            "EXPLICIT_DENY"
            if denied
            else "ALLOWED"
            if allowed
            else "NO_MATCHING_ALLOW"
            if req.subject.authenticated
            else "NO_ACCOUNT"
        )
        if denied or not allowed:
            return Decision(
                request_id=request_id,
                effect="deny",
                reason_code=reason_code,
                matched_policies=[rule.id for rule in effective],
                obligations=_obligations_of(effective),
                policy_version=self.policy.version(),
                expires_at=next((rule.expires_at for rule in effective if rule.expires_at), None),
            )

        combined = [*effective, *escalate_rules] if escalate_rules else effective
        obligations = _obligations_of(combined)
        redacted_paths = list(
            dict.fromkeys(
                p
                for ob in obligations
                if ob.get("type") == "redact"
                for p in ob.get("fields", [])
            )
        )
        field_filter = (
            [FieldPermission(path=p, readable=False, writable=False) for p in redacted_paths]
            if redacted_paths
            else None
        )
        return Decision(
            request_id=request_id,
            effect="allow",
            reason_code="ALLOWED",
            matched_policies=[rule.id for rule in combined],
            obligations=obligations,
            policy_version=self.policy.version(),
            expires_at=next((rule.expires_at for rule in effective if rule.expires_at), None),
            field_filter=field_filter,
        )

    def authorize_batch(self, requests: Sequence[AuthorizationRequest | Mapping[str, Any]]) -> list[Decision]:
        return [self.authorize_sync(req) for req in requests]

    def _escalate_rules_for(self, request: AuthorizationRequest) -> list[Policy]:
        return [rule for rule in self.policy.matching(request, self._clock()) if rule.effect == "escalate"]

    def is_discoverable_sync(
        self,
        res: Resource,
        subject_value: Subject,
        context: RequestContext | None = None,
    ) -> bool:
        ctx = dict(context or {})
        req = AuthorizationRequest(
            subject=subject_value,
            operation="discover",
            resource=ResourceRef(id=res.id, version=res.version),
            purpose=ctx.get("purpose"),
            context=ctx,
        )
        d = self.authorize_sync(req)
        if d.effect == "allow":
            return True
        if d.reason_code == "NO_MATCHING_ALLOW":
            grants = self._active_delegations_for(subject_value.id, res.id, "discover", ctx.get("purpose"))
            return any(self._resolve_delegated_decision_sync(grant, req, d) is not None for grant in grants)
        return False

    async def authorize(
        self,
        request: AuthorizationRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Decision:
        return self.authorize_sync(request, **kwargs)

    async def simulate(
        self,
        request: AuthorizationRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> SimulateResult:
        req = AuthorizationRequest.from_input(request if request is not None else kwargs)
        decision = await self.authorize(req)
        matched_policies = self.policy.matching(req, self._clock())
        matching_delegations = self._active_delegations_for(
            req.subject.id,
            req.resource.id,
            req.operation,
            req.purpose if req.purpose is not None else req.context.get("purpose"),
            req.scope,
        )
        if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and req.subject.authenticated:
            for grant in matching_delegations:
                delegated = self._resolve_delegated_decision_sync(grant, req, decision)
                if delegated is not None:
                    decision = delegated
                    break
        return SimulateResult(
            decision=decision,
            matched_policies=matched_policies,
            matching_delegations=[_clone_delegation(g) for g in matching_delegations],
        )

    def _is_delegation_chain_valid(self, grant: DelegationGrant) -> bool:
        now_ms = float(dt_to_epoch_ms(self._clock()))
        seen: set[str] = set()
        current: DelegationGrant | None = grant
        while current is not None:
            if current.id in seen:
                return False
            seen.add(current.id)
            stored = self._delegations.get(current.id)
            if stored is None or not _delegation_structurally_matches(stored, current):
                return False
            exp_ms = parse_timestamp_ms(stored.expires_at)
            if not math.isfinite(exp_ms) or exp_ms <= now_ms:
                return False
            if not stored.parent_grant_id:
                break
            parent = self._delegations.get(stored.parent_grant_id)
            if parent is None or parent.to_subject.id != stored.from_subject.id:
                return False
            current = parent
        return True

    def _resolve_delegation_chain(self, grant: DelegationGrant) -> list[DelegationGrant] | None:
        stored_leaf = self._delegations.get(grant.id)
        if stored_leaf is None or not _delegation_structurally_matches(stored_leaf, grant):
            return None
        chain: list[DelegationGrant] = []
        seen: set[str] = set()
        current: DelegationGrant | None = stored_leaf
        while current is not None:
            if current.id in seen:
                return None
            seen.add(current.id)
            chain.insert(0, current)
            if not current.parent_grant_id:
                break
            parent = self._delegations.get(current.parent_grant_id)
            if parent is None or parent.to_subject.id != current.from_subject.id:
                return None
            current = parent
        return chain

    def _resolve_delegated_decision_sync(
        self,
        grant: DelegationGrant,
        request: AuthorizationRequest,
        base_decision: Decision,
    ) -> Decision | None:
        if not request.subject.authenticated:
            return None
        chain = self._resolve_delegation_chain(grant)
        if not chain:
            return None
        stored_root_from = chain[0].from_subject
        if not stored_root_from.authenticated:
            return None
        root_from = (
            self._resolve_subject(stored_root_from.id) or stored_root_from
            if self._resolve_subject is not None
            else stored_root_from
        )
        if not root_from.authenticated:
            return None

        root_req = AuthorizationRequest(
            request_id=request.request_id,
            subject=root_from,
            operation=request.operation,
            resource=request.resource,
            scope=request.scope,
            proposed_input=request.proposed_input,
            purpose=request.purpose,
            context=request.context,
        )
        root_decision = self.authorize_sync(root_req)
        collected_obligations: list[Obligation] = []
        matched_policies: list[str] = []

        if root_decision.effect == "deny":
            if root_decision.reason_code in ("EXPLICIT_DENY", "SENSITIVITY_CEILING_EXCEEDED") or self._strict_delegation:
                return None
            del_req = AuthorizationRequest(
                request_id=request.request_id,
                subject=root_from,
                operation="delegate",
                resource=request.resource,
                scope=request.scope,
                proposed_input=request.proposed_input,
                purpose=request.purpose,
                context=request.context,
            )
            del_decision = self.authorize_sync(del_req)
            if del_decision.effect != "allow":
                return None
            collected_obligations.extend(del_decision.obligations)
            collected_obligations.extend(root_decision.obligations)
        else:
            collected_obligations.extend(root_decision.obligations)

        for i in range(len(chain) - 1):
            hop = chain[i]
            stored_inter = hop.to_subject
            intermediate = (
                self._resolve_subject(stored_inter.id) or stored_inter
                if self._resolve_subject is not None
                else stored_inter
            )
            if not intermediate.authenticated:
                return None
            inter_req = AuthorizationRequest(
                request_id=request.request_id,
                subject=intermediate,
                operation=request.operation,
                resource=request.resource,
                scope=request.scope,
                proposed_input=request.proposed_input,
                purpose=request.purpose,
                context=request.context,
            )
            inter_decision = self.authorize_sync(inter_req)
            if inter_decision.reason_code in ("EXPLICIT_DENY", "SENSITIVITY_CEILING_EXCEEDED"):
                return None
            if inter_decision.obligations:
                collected_obligations.extend(inter_decision.obligations)

        for hop in chain:
            matched_policies.append(f"delegation:{hop.id}")
            if hop.obligations:
                collected_obligations.extend(hop.obligations)

        for rule in self._escalate_rules_for(request):
            matched_policies.append(rule.id)
            if rule.obligations:
                collected_obligations.extend(rule.obligations)

        return Decision(
            request_id=base_decision.request_id,
            effect="allow",
            reason_code="DELEGATED_ALLOW",
            matched_policies=matched_policies,
            obligations=collected_obligations,
            policy_version=base_decision.policy_version,
            expires_at=base_decision.expires_at,
            field_filter=base_decision.field_filter,
        )

    def _authorize_read_or_delegated_sync(
        self,
        subject_value: Subject,
        res: Resource,
        context: RequestContext,
        scope: Scope | None = None,
    ) -> Decision:
        req = AuthorizationRequest(
            subject=subject_value,
            operation="read",
            resource=ResourceRef(id=res.id, version=res.version),
            scope=scope,
            purpose=context.get("purpose"),
            context=context,
        )
        decision = self.authorize_sync(req)
        if decision.effect == "allow":
            return decision
        if decision.reason_code == "NO_MATCHING_ALLOW" and subject_value.authenticated:
            for grant in self._active_delegations_for(subject_value.id, res.id, "read", context.get("purpose"), scope):
                delegated = self._resolve_delegated_decision_sync(grant, req, decision)
                if delegated is not None:
                    return delegated
        return decision

    def _active_delegations_for(
        self,
        subject_id: str,
        resource_id: str,
        operation: Operation,
        purpose: str | None = None,
        scope: Scope | None = None,
    ) -> list[DelegationGrant]:
        return [
            grant
            for grant in self._delegations.values()
            if grant.to_subject.id == subject_id
            and self._is_delegation_chain_valid(grant)
            and matches_resource_pattern(grant.capability, resource_id)
            and operation in grant.operations
            and (not grant.purpose or grant.purpose == purpose)
            and _matches_scope(grant.scope, scope)
        ]

    def _delegation_chain_for(self, grant: DelegationGrant) -> list[str]:
        chain = self._resolve_delegation_chain(grant)
        return [g.id for g in chain] if chain else [grant.id]

    async def discover(
        self,
        *,
        subject: Subject,
        context: RequestContext | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
    ) -> list[AuthorizedResource]:
        ctx = dict(context or {})
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        output: list[AuthorizedResource] = []
        for res in self._resources.values():
            auth_req = AuthorizationRequest(
                subject=subject,
                operation="discover",
                resource=ResourceRef(id=res.id, version=res.version),
                scope=scope,
                purpose=eff_purpose,
                context=ctx,
            )
            d = await self.authorize(auth_req)
            allowed = d.effect == "allow"
            if not allowed and d.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
                grants = self._active_delegations_for(subject.id, res.id, "discover", eff_purpose, scope)
                allowed = any(self._resolve_delegated_decision_sync(g, auth_req, d) is not None for g in grants)
            if allowed:
                output.append(
                    AuthorizedResource(
                        ref=ResourceRef(id=res.id, version=res.version),
                        type=res.type,
                        visibility="listed",
                        sensitivity=res.sensitivity,
                        description=res.description,
                        capabilities=[],
                    )
                )
        return output

    async def project(
        self,
        *,
        subject: Subject,
        context: RequestContext | None = None,
        goal: str | None = None,
        scope: Scope | None = None,
        issue_tokens: bool = True,
    ) -> AuthorizedView:
        self._prune_expired_action_tokens()
        ctx = dict(context or {})
        purpose = ctx.get("purpose")
        resources_out: list[AuthorizedResource] = []
        capabilities_out: list[AuthorizedCapability] = []

        for res in self._resources.values():
            ref = ResourceRef(id=res.id, version=res.version)
            discover_req = AuthorizationRequest(subject=subject, operation="discover", resource=ref, scope=scope, purpose=purpose, context=ctx)
            discover = await self.authorize(discover_req)
            discover_allowed = discover.effect == "allow"
            if not discover_allowed and discover.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
                d_grants = self._active_delegations_for(subject.id, res.id, "discover", purpose, scope)
                r_grants = self._active_delegations_for(subject.id, res.id, "read", purpose, scope)
                read_base_req = AuthorizationRequest(subject=subject, operation="read", resource=ref, scope=scope, purpose=purpose, context=ctx)
                discover_allowed = any(
                    self._resolve_delegated_decision_sync(g, discover_req, discover) is not None for g in d_grants
                ) or any(
                    self._resolve_delegated_decision_sync(g, read_base_req, discover) is not None for g in r_grants
                )
            if not discover_allowed:
                continue

            visibility: Visibility = "listed"
            schema: JsonSchema | None = None
            inspect_req = AuthorizationRequest(subject=subject, operation="inspect", resource=ref, scope=scope, purpose=purpose, context=ctx)
            inspect_d = await self.authorize(inspect_req)
            inspect_allowed = inspect_d.effect == "allow" or (
                inspect_d.reason_code == "NO_MATCHING_ALLOW"
                and subject.authenticated
                and any(
                    self._resolve_delegated_decision_sync(g, inspect_req, inspect_d) is not None
                    for g in self._active_delegations_for(subject.id, res.id, "inspect", purpose, scope)
                )
            )
            if inspect_allowed:
                visibility = "inspectable"
                schema = res.schema

            read_req = AuthorizationRequest(subject=subject, operation="read", resource=ref, scope=scope, purpose=purpose, context=ctx)
            read_d = await self.authorize(read_req)
            if read_d.effect != "allow" and read_d.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
                for grant in self._active_delegations_for(subject.id, res.id, "read", purpose, scope):
                    delegated_read = self._resolve_delegated_decision_sync(grant, read_req, read_d)
                    if delegated_read is not None:
                        read_d = delegated_read
                        break

            fields: list[FieldPermission] | None = None
            if read_d.effect == "allow":
                visibility = "readable"
                schema = res.schema
                redacted_list = list(
                    dict.fromkeys(
                        p
                        for ob in read_d.obligations
                        if ob.get("type") == "redact"
                        for p in ob.get("fields", [])
                    )
                )
                redacted_set = set(redacted_list)
                update_allowed = (
                    self.authorize_sync(
                        AuthorizationRequest(
                            subject=subject,
                            operation="update",
                            resource=ref,
                            scope=scope,
                            purpose=purpose,
                            context=ctx,
                        )
                    ).effect
                    == "allow"
                )
                perm_list: list[FieldPermission] = [
                    FieldPermission(path=p, readable=False, writable=False) for p in redacted_list
                ]
                if update_allowed and isinstance(res.schema, Mapping) and isinstance(res.schema.get("properties"), Mapping):
                    for key in res.schema["properties"].keys():
                        if key not in redacted_set:
                            perm_list.append(FieldPermission(path=str(key), readable=True, writable=True))
                fields = perm_list

            resources_out.append(
                AuthorizedResource(
                    ref=ref,
                    type=res.type,
                    visibility=visibility,
                    sensitivity=res.sensitivity,
                    description=res.description,
                    schema=schema,
                    metadata=res.metadata,
                    fields=fields,
                    capabilities=[],
                )
            )

        for cap in self._capabilities.values():
            op = cap.operation
            ref = ResourceRef(id=cap.id, version=cap.version)
            cap_req = AuthorizationRequest(subject=subject, operation=op, resource=ref, scope=scope, purpose=purpose, context=ctx)
            d = await self.authorize(cap_req)
            if d.effect != "allow" and d.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
                for grant in self._active_delegations_for(subject.id, cap.id, op, purpose, scope):
                    delegated_cap = self._resolve_delegated_decision_sync(grant, cap_req, d)
                    if delegated_cap is not None:
                        d = delegated_cap
                        break
            if d.effect == "allow":
                action_token: str | None = None
                if issue_tokens:
                    action_token = _b64url_encode(secrets.token_bytes(24))
                    audience = str(ctx.get("channel") or "default")
                    _set_bounded(
                        self._action_tokens,
                        action_token,
                        _ActionTokenEntry(
                            capability=cap.id,
                            subject_id=subject.id,
                            policy_version=d.policy_version,
                            audience=audience,
                            expires_at=dt_to_epoch_ms(self._clock()) + 5 * 60_000,
                        ),
                        MAX_ACTION_TOKENS,
                    )
                authorized = AuthorizedCapability(
                    id=cap.id,
                    operation=cap.operation,
                    description=cap.description,
                    input_schema=cap.input_schema,
                    output_schema=cap.output_schema,
                    risk=cap.risk,
                    side_effects=list(cap.side_effects),
                    confirmation=cap.confirmation,
                    reversibility=cap.reversibility,
                    ui_hints=cap.ui_hints,
                    obligations=copy.deepcopy(d.obligations),
                    action_token=action_token,
                )
                capabilities_out.append(authorized)
                parent = next((r for r in resources_out if r.ref.id == cap.id), None)
                if parent is not None:
                    parent.capabilities.append(authorized)
                    if parent.type == "capability" and parent.visibility != "readable":
                        parent.visibility = "usable"

        global_obligations: list[Obligation] = [
            copy.deepcopy(ob)
            for r in self._escalate_rules_for(
                AuthorizationRequest(
                    subject=subject,
                    operation="execute",
                    resource=ResourceRef(id="*"),
                    scope=scope,
                    purpose=purpose,
                    context=ctx,
                )
            )
            for ob in (r.obligations or [])
        ]

        return AuthorizedView(
            view_id=self._nonce(),
            subject_id=subject.id,
            goal=goal,
            purpose=purpose,
            generated_at=to_iso_ms(self._clock()),
            policy_version=self.policy.version(),
            resources=resources_out,
            capabilities=capabilities_out,
            global_obligations=global_obligations,
        )

    def _evaluate_quotas(
        self,
        subject_id: str,
        target_id: str,
        obligations: Sequence[Obligation],
        context: RequestContext,
    ) -> tuple[bool, str | None, dict[str, list[int]], dict[str, tuple[int, int]]]:
        pending_rate_limits: dict[str, list[int]] = {}
        pending_budgets: dict[str, tuple[int, int]] = {}
        now_ms = dt_to_epoch_ms(self._clock())
        for ob in obligations:
            ob_type = ob.get("type")
            if ob_type == "rate_limit":
                max_calls = ob["maxCalls"]
                window_ms = ob["windowMs"]
                key = f"{subject_id}:{target_id}:{window_ms}:{max_calls}"
                if key in pending_rate_limits:
                    current = pending_rate_limits[key]
                else:
                    current = [ts for ts in self._rate_limit_windows.get(key, []) if now_ms - ts < window_ms]
                if len(current) >= max_calls:
                    return False, "RATE_LIMIT_EXCEEDED", {}, {}
                pending_rate_limits[key] = [*current, now_ms]
            elif ob_type == "budget_cap":
                max_units = ob["maxUnits"]
                window_ms = ob.get("windowMs", ob.get("window_ms"))
                key = f"{subject_id}:{target_id}:{window_ms if window_ms is not None else 'total'}"
                units = context.get("budgetUnits", context.get("budget_units", 1))
                if units is None:
                    units = 1
                if not _is_int_strict(units) or int(units) < 1:
                    return False, "INVALID_BUDGET_UNITS", {}, {}
                units_int = int(units)
                existing = pending_budgets.get(key) or self._budget_spent.get(key)
                expired = (
                    existing is not None
                    and _is_finite_number(window_ms)
                    and window_ms > 0
                    and (now_ms - existing[1] >= window_ms)
                )
                spent = 0 if (existing is None or expired) else existing[0]
                window_start_ms = now_ms if (existing is None or expired) else existing[1]
                if spent + units_int > max_units:
                    return False, "BUDGET_EXCEEDED", {}, {}
                pending_budgets[key] = (spent + units_int, window_start_ms)
        return True, None, pending_rate_limits, pending_budgets

    def _commit_quotas(
        self,
        pending_rate_limits: Mapping[str, list[int]],
        pending_budgets: Mapping[str, tuple[int, int]],
    ) -> None:
        for key, nxt in pending_rate_limits.items():
            _set_bounded(self._rate_limit_windows, key, nxt, MAX_RATE_LIMIT_KEYS)
        for key, nxt in pending_budgets.items():
            _set_bounded(self._budget_spent, key, nxt, MAX_BUDGET_KEYS)

    async def prepare_read(
        self,
        *,
        subject: Subject,
        resource: str,
        context: RequestContext | None = None,
        query: dict[str, Any] | None = None,
        fields: list[str] | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
    ) -> PreparedReadResult:
        """Prepare a read() call on a data resource so human_review / confirmation obligations bind to a single-use request_id."""
        res = self._resources.get(resource)
        if res is None or res.read is None:
            raise RuntimeError("GB_RESOURCE_NOT_READABLE")
        ctx = dict(context or {})
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        eval_ctx = {**ctx, "fields": fields} if (fields is not None and "fields" not in ctx) else ctx
        ref = ResourceRef(id=res.id, version=res.version)
        auth_req = AuthorizationRequest(
            subject=subject,
            operation="read",
            resource=ref,
            scope=scope,
            purpose=eff_purpose,
            context=eval_ctx,
        )
        decision = await self.authorize(auth_req)
        if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
            for grant in self._active_delegations_for(subject.id, res.id, "read", eff_purpose, scope):
                delegated_dec = self._resolve_delegated_decision_sync(grant, auth_req, decision)
                if delegated_dec is not None:
                    decision = delegated_dec
                    break
        if decision.effect != "allow":
            raise PermissionError(f"GB_NOT_AUTHORIZED:{decision.reason_code}")

        read_input: dict[str, Any] = {}
        if query is not None:
            read_input["query"] = query
        if fields is not None:
            read_input["fields"] = fields
        if scope is not None:
            read_input["scope"] = scope

        base_binding: dict[str, Any] = {
            "capability": res.id,
            "operation": "read",
            "input": read_input,
            "policyVersion": decision.policy_version,
            "subjectId": subject.id,
        }
        if scope is not None:
            base_binding["scope"] = scope
        if eff_purpose is not None:
            base_binding["purpose"] = eff_purpose
        base_input_hash = canonical_confirmation_hash(base_binding, self._confirmation_key)
        input_hash = canonical_confirmation_hash(
            {**base_binding, "requestId": decision.request_id},
            self._confirmation_key,
        )
        expires_at = dt_to_epoch_ms(self._clock()) + DEFAULT_PREPARED_TTL_MS
        self._prune_expired_prepared()
        if self._persistence is not None:
            await self._persistence.save_prepared_action(
                {
                    "requestId": decision.request_id,
                    "subjectId": subject.id,
                    "capabilityId": res.id,
                    "inputHash": input_hash,
                    "input": read_input,
                    "decision": decision.to_dict(),
                    "policyVersion": decision.policy_version,
                    "expiresAt": to_iso_ms(epoch_ms_to_dt(expires_at)),
                }
            )
        _set_bounded(
            self._prepared,
            decision.request_id,
            _PreparedEntry(
                decision=decision,
                subject_id=subject.id,
                capability_id=res.id,
                operation="read",
                input_hash=input_hash,
                base_input_hash=base_input_hash,
                expires_at=expires_at,
            ),
            MAX_PREPARED_ENTRIES,
        )
        _set_bounded(self._prepared_by_hash, input_hash, decision.request_id, MAX_PREPARED_ENTRIES)
        requires_conf = any(
            ob.get("type") in ("preview_changes", "human_review")
            or (ob.get("type") == "require_confirmation" and ob.get("mode") != "none")
            for ob in decision.obligations
        )
        prep_req = PreparedReadRequest(
            request_id=decision.request_id,
            subject=subject,
            resource=resource,
            query=query,
            fields=fields,
            scope=scope,
            purpose=eff_purpose,
            context=eval_ctx,
        )
        return PreparedReadResult(
            request=prep_req,
            input_hash=input_hash,
            obligations=copy.deepcopy(decision.obligations),
            requires_confirmation=requires_conf,
        )

    async def read(
        self,
        request: PreparedReadRequest | Mapping[str, Any] | None = None,
        *,
        request_id: str | None = None,
        subject: Subject | None = None,
        resource: str | None = None,
        context: RequestContext | None = None,
        query: dict[str, Any] | None = None,
        fields: list[str] | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
        delegation: DelegationGrant | Mapping[str, Any] | None = None,
        confirmation: Confirmation | Mapping[str, Any] | None = None,
    ) -> ReadResult:
        if isinstance(request, PreparedReadRequest):
            request_id = request_id if request_id is not None else request.request_id
            subject = subject if subject is not None else request.subject
            resource = resource if resource is not None else request.resource
            context = context if context is not None else request.context
            query = query if query is not None else request.query
            fields = fields if fields is not None else request.fields
            scope = scope if scope is not None else request.scope
            purpose = purpose if purpose is not None else request.purpose
        elif isinstance(request, Mapping):
            request_id = request_id if request_id is not None else request.get("request_id", request.get("requestId"))
            if subject is None and "subject" in request:
                subject = Subject.from_dict(request["subject"])
            resource = resource if resource is not None else request.get("resource")
            context = context if context is not None else request.get("context")
            query = query if query is not None else request.get("query")
            fields = fields if fields is not None else request.get("fields")
            scope = scope if scope is not None else request.get("scope")
            purpose = purpose if purpose is not None else request.get("purpose")
            delegation = delegation if delegation is not None else request.get("delegation")
            confirmation = confirmation if confirmation is not None else request.get("confirmation")

        if subject is None or resource is None:
            raise ValueError("GB_INVALID_INPUT:subject and resource are required")

        res = self._resources.get(resource)
        if res is None or res.read is None:
            raise RuntimeError("GB_RESOURCE_NOT_READABLE")
        ctx = dict(context or {})
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        eval_ctx = {**ctx, "fields": fields} if (fields is not None and "fields" not in ctx) else ctx
        ref = ResourceRef(id=res.id, version=res.version)
        auth_req = AuthorizationRequest(
            request_id=request_id,
            subject=subject,
            operation="read",
            resource=ref,
            scope=scope,
            purpose=eff_purpose,
            context=eval_ctx,
        )
        decision = await self.authorize(auth_req)
        used_grant: DelegationGrant | None = None
        if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
            candidates: list[DelegationGrant] = []
            if delegation is not None:
                g = DelegationGrant.from_dict(delegation)
                if (
                    self._is_delegation_chain_valid(g)
                    and g.to_subject.id == subject.id
                    and matches_resource_pattern(g.capability, res.id)
                    and "read" in g.operations
                    and (not g.purpose or g.purpose == eff_purpose)
                    and _matches_scope(g.scope, scope)
                ):
                    stored = self._delegations.get(g.id)
                    if stored is not None:
                        candidates.append(stored)
            else:
                candidates.extend(self._active_delegations_for(subject.id, res.id, "read", eff_purpose, scope))
            for candidate in candidates:
                delegated_decision = self._resolve_delegated_decision_sync(candidate, auth_req, decision)
                if delegated_decision is not None:
                    used_grant = candidate
                    decision = delegated_decision
                    break

        obo_raw = eval_ctx.get("onBehalfOf", eval_ctx.get("on_behalf_of"))
        obo = ActorRef.from_dict(obo_raw) if obo_raw is not None else None
        prov = eval_ctx.get("provenance")

        if decision.effect != "allow":
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                capability=res.id,
                operation="read",
                resource_refs=[ResourceRef(id=res.id)],
                provenance=prov,
                decision=decision,
                denied_subject=subject,
            )
            raise PermissionError(f"GB_NOT_AUTHORIZED:{decision.reason_code}")

        read_input: dict[str, Any] = {}
        if query is not None:
            read_input["query"] = query
        if fields is not None:
            read_input["fields"] = fields
        if scope is not None:
            read_input["scope"] = scope

        base_read_binding: dict[str, Any] = {
            "capability": res.id,
            "operation": "read",
            "input": read_input,
            "policyVersion": decision.policy_version,
            "subjectId": subject.id,
        }
        if scope is not None:
            base_read_binding["scope"] = scope
        if eff_purpose is not None:
            base_read_binding["purpose"] = eff_purpose
        base_read_input_hash = canonical_confirmation_hash(base_read_binding, self._confirmation_key)
        expected_read_confirm_hash = (
            canonical_confirmation_hash({**base_read_binding, "requestId": request_id}, self._confirmation_key)
            if request_id is not None
            else base_read_input_hash
        )
        bound_prepared_read_id: str | None = None
        conf_obj = Confirmation.from_dict(confirmation) if confirmation is not None else None
        now_ms = dt_to_epoch_ms(self._clock())

        def _stale_read_decision() -> Decision:
            return Decision(
                request_id=decision.request_id,
                effect="deny",
                reason_code="PREPARED_DECISION_STALE",
                matched_policies=list(decision.matched_policies),
                obligations=copy.deepcopy(decision.obligations),
                policy_version=decision.policy_version,
                expires_at=decision.expires_at,
            )

        if request_id:
            if request_id in self._consumed_prepared_ids:
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    capability=res.id,
                    operation="read",
                    resource_refs=[ResourceRef(id=res.id)],
                    provenance=prov,
                    input_hash=base_read_input_hash,
                    decision=_stale_read_decision(),
                    denied_subject=subject,
                )
                raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")
            mem_prepared = self._prepared.get(request_id)
            if mem_prepared is not None:
                bound_prepared_read_id = request_id
                if (
                    mem_prepared.decision.policy_version != self.policy.version()
                    or mem_prepared.subject_id != subject.id
                    or mem_prepared.capability_id != res.id
                    or not hashes_match(mem_prepared.input_hash, expected_read_confirm_hash)
                    or mem_prepared.expires_at <= now_ms
                ):
                    await self._record_denied(
                        actor=_receipt_actor(subject),
                        on_behalf_of=obo,
                        capability=res.id,
                        operation="read",
                        resource_refs=[ResourceRef(id=res.id)],
                        provenance=prov,
                        input_hash=base_read_input_hash,
                        decision=_stale_read_decision(),
                        denied_subject=subject,
                    )
                    raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")
            elif self._persistence is not None:
                try:
                    persisted = await self._persistence.prepared_action(request_id)
                except Exception:
                    persisted = None
                if persisted is not None:
                    bound_prepared_read_id = request_id
                    raw_exp = persisted.get("expiresAt")
                    exp_ms = parse_timestamp_ms(raw_exp) if raw_exp is not None else math.inf
                    if (
                        persisted.get("policyVersion") != self.policy.version()
                        or bool(persisted.get("consumedAt"))
                        or persisted.get("subjectId") != subject.id
                        or persisted.get("capabilityId") != res.id
                        or not hashes_match(str(persisted.get("inputHash", "")), expected_read_confirm_hash)
                        or exp_ms <= now_ms
                    ):
                        await self._record_denied(
                            actor=_receipt_actor(subject),
                            on_behalf_of=obo,
                            capability=res.id,
                            operation="read",
                            resource_refs=[ResourceRef(id=res.id)],
                            provenance=prov,
                            input_hash=base_read_input_hash,
                            decision=_stale_read_decision(),
                            denied_subject=subject,
                        )
                        raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")
        elif conf_obj is not None:
            mapped_id = self._prepared_by_hash.get(conf_obj.input_hash)
            if mapped_id is not None:
                mem_prepared = self._prepared.get(mapped_id)
                if (
                    mem_prepared is None
                    or mapped_id in self._consumed_prepared_ids
                    or mem_prepared.decision.policy_version != self.policy.version()
                    or mem_prepared.subject_id != subject.id
                    or mem_prepared.capability_id != res.id
                    or not hashes_match(mem_prepared.base_input_hash, base_read_input_hash)
                    or mem_prepared.expires_at <= now_ms
                ):
                    await self._record_denied(
                        actor=_receipt_actor(subject),
                        on_behalf_of=obo,
                        capability=res.id,
                        operation="read",
                        resource_refs=[ResourceRef(id=res.id)],
                        provenance=prov,
                        input_hash=base_read_input_hash,
                        decision=_stale_read_decision(),
                        denied_subject=subject,
                    )
                    raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")
                bound_prepared_read_id = mapped_id
                expected_read_confirm_hash = mem_prepared.input_hash
            elif conf_obj.input_hash in self._consumed_prepared_hashes:
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    capability=res.id,
                    operation="read",
                    resource_refs=[ResourceRef(id=res.id)],
                    provenance=prov,
                    input_hash=base_read_input_hash,
                    decision=_stale_read_decision(),
                    denied_subject=subject,
                )
                raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")

        requires_read_conf = any(
            ob.get("type") in ("preview_changes", "human_review")
            or (ob.get("type") == "require_confirmation" and ob.get("mode") != "none")
            for ob in decision.obligations
        )
        if requires_read_conf:
            is_hr = any(
                ob.get("type") == "human_review" or (ob.get("type") == "require_confirmation" and ob.get("mode") == "human_review")
                for ob in decision.obligations
            )
            synthetic_cap = Capability(
                id=res.id,
                type="capability",
                version=res.version,
                sensitivity=res.sensitivity,
                schema=res.schema,
                operation="read",
                input_schema=res.schema,
                output_schema=res.schema,
                side_effects=[],
                risk="medium",
                confirmation="human_review" if is_hr else "explicit",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: None,
            )
            synthetic_exec_req = ExecutionRequest(
                request_id=request_id,
                subject=subject,
                capability=res.id,
                operation="read",
                input=read_input,
                scope=scope,
                purpose=eff_purpose,
                confirmation=conf_obj,
                context=eval_ctx,
            )
            if not await self._verify_confirmation(conf_obj, expected_read_confirm_hash, synthetic_exec_req, synthetic_cap, decision):
                denied_dec = Decision(
                    request_id=decision.request_id,
                    effect="deny",
                    reason_code="CONFIRMATION_REQUIRED",
                    matched_policies=list(decision.matched_policies),
                    obligations=copy.deepcopy(decision.obligations),
                    policy_version=decision.policy_version,
                    expires_at=decision.expires_at,
                )
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    capability=res.id,
                    operation="read",
                    resource_refs=[ResourceRef(id=res.id)],
                    provenance=prov,
                    input_hash=expected_read_confirm_hash,
                    decision=denied_dec,
                    denied_subject=subject,
                )
                raise PermissionError("GB_NOT_AUTHORIZED:CONFIRMATION_REQUIRED")
            # Enforce single-use confirmation on read()
            if bound_prepared_read_id is not None:
                if bound_prepared_read_id in self._consumed_prepared_ids:
                    raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")
                self._prepared.pop(bound_prepared_read_id, None)
                if self._prepared_by_hash.get(expected_read_confirm_hash) == bound_prepared_read_id:
                    del self._prepared_by_hash[expected_read_confirm_hash]
                _add_bounded(self._consumed_prepared_ids, bound_prepared_read_id, MAX_CONSUMED_PREPARED)
                _add_bounded(self._consumed_prepared_hashes, expected_read_confirm_hash, MAX_CONSUMED_PREPARED)
                if self._persistence is not None and hasattr(self._persistence, "consume_prepared_action"):
                    consumed = await self._persistence.consume_prepared_action(bound_prepared_read_id)
                    if consumed is False:
                        raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")
            elif conf_obj is not None:
                _add_bounded(self._consumed_prepared_hashes, conf_obj.input_hash, MAX_CONSUMED_PREPARED)

        ok_quota, quota_reason, pending_rl, pending_b = self._evaluate_quotas(subject.id, res.id, decision.obligations, eval_ctx)
        if not ok_quota:
            denied_dec = Decision(
                request_id=decision.request_id,
                effect="deny",
                reason_code=quota_reason or "RATE_LIMIT_EXCEEDED",
                matched_policies=list(decision.matched_policies),
                obligations=copy.deepcopy(decision.obligations),
                policy_version=decision.policy_version,
                expires_at=decision.expires_at,
            )
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                capability=res.id,
                operation="read",
                resource_refs=[ResourceRef(id=res.id)],
                provenance=prov,
                input_hash=expected_read_confirm_hash,
                decision=denied_dec,
                denied_subject=subject,
            )
            raise PermissionError(f"GB_NOT_AUTHORIZED:{quota_reason}")
        self._commit_quotas(pending_rl, pending_b)

        raw = await maybe_await(
            res.read(
                {
                    "subject": subject,
                    "query": query,
                    "fields": fields,
                    "scope": scope,
                    "context": eval_ctx,
                }
            )
        )
        redact_fields = [p for ob in decision.obligations if ob.get("type") == "redact" for p in ob.get("fields", [])]
        items = [redact_value(item, redact_fields) for item in raw]
        prov_tags = list(dict.fromkeys([*(res.provenance_tags or []), *(["restricted_data"] if res.sensitivity == "restricted" else [])]))
        receipt = await self._record(
            status="succeeded",
            actor=_receipt_actor(subject),
            on_behalf_of=obo,
            delegation_chain=self._delegation_chain_for(used_grant) if used_grant is not None else None,
            approved_by=conf_obj.confirmed_by if conf_obj is not None else None,
            provenance=prov_tags if prov_tags else prov,
            capability=res.id,
            operation="read",
            resource_refs=[ResourceRef(id=res.id)],
            input_hash=_hash_value(read_input, self._confirmation_key),
            decision=decision,
        )
        return ReadResult(items=items, receipt_id=receipt.id, provenance_tags=prov_tags)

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
        cap = self._capabilities.get(capability)
        if cap is None:
            raise KeyError("GB_CAPABILITY_NOT_FOUND")
        errors = validate_schema(input, cap.input_schema)
        if errors:
            raise ValueError(f"GB_INVALID_INPUT:{';'.join(errors)}")
        ctx = dict(context or {})
        op = cap.operation
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        ref = ResourceRef(id=cap.id, version=cap.version)
        auth_req = AuthorizationRequest(
            subject=subject,
            operation=op,
            resource=ref,
            scope=scope,
            proposed_input=input,
            purpose=eff_purpose,
            context=ctx,
        )
        decision = await self.authorize(auth_req)
        if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
            for grant in self._active_delegations_for(subject.id, cap.id, op, eff_purpose, scope):
                delegated_dec = self._resolve_delegated_decision_sync(grant, auth_req, decision)
                if delegated_dec is not None:
                    decision = delegated_dec
                    break
        if decision.effect != "allow":
            raise PermissionError(f"GB_NOT_AUTHORIZED:{decision.reason_code}")

        base_binding: dict[str, Any] = {
            "capability": cap.id,
            "operation": op,
            "input": input,
            "policyVersion": decision.policy_version,
            "subjectId": subject.id,
        }
        if scope is not None:
            base_binding["scope"] = scope
        if eff_purpose is not None:
            base_binding["purpose"] = eff_purpose
        base_input_hash = canonical_confirmation_hash(base_binding, self._confirmation_key)
        # Bind prepared inputHash to the unique decision.request_id so re-prepare() yields a distinct hash
        # and can NEVER replay a previously approved confirmation.
        input_hash = canonical_confirmation_hash(
            {**base_binding, "requestId": decision.request_id},
            self._confirmation_key,
        )
        expires_at = dt_to_epoch_ms(self._clock()) + DEFAULT_PREPARED_TTL_MS
        self._prune_expired_prepared()
        if self._persistence is not None:
            await self._persistence.save_prepared_action(
                {
                    "requestId": decision.request_id,
                    "subjectId": subject.id,
                    "capabilityId": cap.id,
                    "inputHash": input_hash,
                    "input": input,
                    "decision": decision.to_dict(),
                    "policyVersion": decision.policy_version,
                    "expiresAt": to_iso_ms(epoch_ms_to_dt(expires_at)),
                }
            )
        _set_bounded(
            self._prepared,
            decision.request_id,
            _PreparedEntry(
                decision=decision,
                subject_id=subject.id,
                capability_id=cap.id,
                operation=op,
                input_hash=input_hash,
                base_input_hash=base_input_hash,
                expires_at=expires_at,
            ),
            MAX_PREPARED_ENTRIES,
        )
        _set_bounded(self._prepared_by_hash, input_hash, decision.request_id, MAX_PREPARED_ENTRIES)

        exec_req = ExecutionRequest(
            request_id=decision.request_id,
            subject=subject,
            capability=cap.id,
            operation=op,
            resource=ref,
            input=input,
            scope=scope,
            purpose=eff_purpose,
            context=ctx,
        )
        return PreparedActionResult(
            request=exec_req,
            input_hash=input_hash,
            preview=PreparedPreview(
                capability=cap.id,
                input=input,
                side_effects=list(cap.side_effects),
                risk=cap.risk,
                ui_hints=cap.ui_hints,
            ),
            obligations=copy.deepcopy(decision.obligations),
            requires_confirmation=self.requires_confirmation(cap, decision),
        )

    async def _verify_confirmation(
        self,
        confirmation: Confirmation | None,
        input_hash: str,
        request: ExecutionRequest,
        cap: Capability,
        decision: Decision,
    ) -> bool:
        if confirmation is None or not hashes_match(confirmation.input_hash, input_hash):
            return False
        requires_human_review = cap.confirmation == "human_review" or any(
            ob.get("type") == "human_review"
            or (ob.get("type") == "require_confirmation" and ob.get("mode") == "human_review")
            for ob in decision.obligations
        )
        if requires_human_review:
            if request.subject.type == "user" and request.subject.authenticated and confirmation.confirmed_by == request.subject.id:
                return bool(
                    await maybe_await(
                        self._approver_policy(
                            ApproverContext(subject=request.subject, approver=request.subject, capability=cap, input=request.input)
                        )
                    )
                )
            approver = confirmation.approver_subject
            if (
                approver is not None
                and approver.id == confirmation.confirmed_by
                and approver.authenticated
                and approver.type == "user"
            ):
                return bool(
                    await maybe_await(
                        self._approver_policy(
                            ApproverContext(subject=request.subject, approver=approver, capability=cap, input=request.input)
                        )
                    )
                )
            return False

        if confirmation.confirmed_by == request.subject.id:
            return bool(
                await maybe_await(
                    self._approver_policy(
                        ApproverContext(subject=request.subject, approver=request.subject, capability=cap, input=request.input)
                    )
                )
            )
        approver = confirmation.approver_subject
        if approver is not None and approver.id == confirmation.confirmed_by:
            return bool(
                await maybe_await(
                    self._approver_policy(
                        ApproverContext(subject=request.subject, approver=approver, capability=cap, input=request.input)
                    )
                )
            )
        return False

    def _build_execution_request(
        self,
        request: ExecutionRequest | Mapping[str, Any] | None,
        overrides: dict[str, Any],
    ) -> ExecutionRequest:
        if isinstance(request, ExecutionRequest):
            base: dict[str, Any] = {
                "request_id": request.request_id,
                "subject": request.subject,
                "capability": request.capability,
                "operation": request.operation,
                "resource": request.resource,
                "input": request.input,
                "scope": request.scope,
                "purpose": request.purpose,
                "context": dict(request.context),
                "action_token": request.action_token,
                "confirmation": request.confirmation,
                "idempotency_key": request.idempotency_key,
                "delegation": request.delegation,
                "signal": request.signal,
                "on_progress": request.on_progress,
                "on_behalf_of": request.on_behalf_of,
            }
        elif isinstance(request, Mapping):
            base = dict(request)
        else:
            base = {}

        base.update({k: v for k, v in overrides.items() if v is not None or k in ("input",)})
        raw_conf = base.get("confirmation")
        raw_del = base.get("delegation")
        raw_obo = base.get("on_behalf_of", base.get("onBehalfOf"))
        raw_res = base.get("resource")
        res_ref = (
            ResourceRef(id=raw_res.id, version=raw_res.version)
            if isinstance(raw_res, Resource)
            else ResourceRef.from_dict(raw_res)
            if raw_res is not None
            else None
        )
        return ExecutionRequest(
            request_id=base.get("request_id", base.get("requestId")),
            subject=Subject.from_dict(base["subject"]),
            capability=str(base["capability"]),
            operation=base.get("operation"),
            resource=res_ref,
            input=base.get("input"),
            scope=base.get("scope"),
            purpose=base.get("purpose"),
            context=dict(base.get("context") or {}),
            action_token=base.get("action_token", base.get("actionToken")),
            confirmation=Confirmation.from_dict(raw_conf) if raw_conf is not None else None,
            idempotency_key=base.get("idempotency_key", base.get("idempotencyKey")),
            delegation=DelegationGrant.from_dict(raw_del) if raw_del is not None else None,
            signal=base.get("signal"),
            on_progress=base.get("on_progress", base.get("onProgress")),
            on_behalf_of=ActorRef.from_dict(raw_obo) if raw_obo is not None else None,
        )

    async def execute_with_result(
        self,
        request: ExecutionRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> ExecuteWithResult:
        req = self._build_execution_request(request, kwargs)
        cap = self._capabilities.get(req.capability)
        actor = _receipt_actor(req.subject)
        obo = req.on_behalf_of
        if obo is None:
            raw_ctx_obo = req.context.get("onBehalfOf", req.context.get("on_behalf_of"))
            if raw_ctx_obo is not None:
                obo = ActorRef.from_dict(raw_ctx_obo)
        provenance = req.context.get("provenance")
        purpose = req.purpose if req.purpose is not None else req.context.get("purpose")

        base_binding: dict[str, Any] = {
            "capability": cap.id if cap is not None else req.capability,
            "operation": cap.operation if cap is not None else (req.operation or "execute"),
            "input": req.input,
            "policyVersion": self.policy.version(),
            "subjectId": req.subject.id,
        }
        if req.scope is not None:
            base_binding["scope"] = req.scope
        if purpose is not None:
            base_binding["purpose"] = purpose

        try:
            base_input_hash = canonical_confirmation_hash(base_binding, self._confirmation_key)
        except Exception:
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=provenance,
                    capability=req.capability,
                    operation=cap.operation if cap is not None else (req.operation or "execute"),
                    decision=self._denial(req, "INVALID_INPUT"),
                    denied_subject=req.subject,
                )
            )
        expected_confirm_hash = base_input_hash

        if cap is None:
            dec = await self.authorize(
                AuthorizationRequest(
                    request_id=req.request_id,
                    subject=req.subject,
                    operation=req.operation or "execute",
                    resource=ResourceRef(id=req.capability),
                    scope=req.scope,
                    proposed_input=req.input,
                    purpose=purpose,
                    context=req.context,
                )
            )
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=provenance,
                    capability=req.capability,
                    operation=req.operation or "execute",
                    input_hash=base_input_hash,
                    decision=dec,
                    denied_subject=req.subject,
                )
            )

        operation = cap.operation
        refs = _resource_refs_for(operation, cap.id, req.input)

        if operation == "move":
            if not isinstance(req.input, Mapping) or not isinstance(req.input.get("id"), str) or not isinstance(req.input.get("toType"), str):
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(req, "INVALID_INPUT"),
                        denied_subject=req.subject,
                    )
                )

        if cap.idempotency == "required" and not req.idempotency_key:
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=provenance,
                    capability=cap.id,
                    operation=operation,
                    resource_refs=refs,
                    input_hash=base_input_hash,
                    decision=self._denial(req, "IDEMPOTENCY_KEY_REQUIRED"),
                    denied_subject=req.subject,
                )
            )

        # Synchronously validate and reserve single-use actionToken to eliminate async TOCTOU races
        reserved_action_token: str | None = None
        if self._require_action_token and not req.action_token:
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=provenance,
                    capability=cap.id,
                    operation=operation,
                    resource_refs=refs,
                    input_hash=base_input_hash,
                    decision=self._denial(req, "INVALID_ACTION_TOKEN"),
                    denied_subject=req.subject,
                )
            )
        if req.action_token:
            if req.action_token in self._in_flight_action_tokens:
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(req, "INVALID_ACTION_TOKEN"),
                        denied_subject=req.subject,
                    )
                )
            token = self._action_tokens.get(req.action_token)
            if (
                token is None
                or token.capability != cap.id
                or token.subject_id != req.subject.id
                or token.audience != str(req.context.get("channel") or "default")
                or token.policy_version != self.policy.version()
                or token.expires_at <= dt_to_epoch_ms(self._clock())
            ):
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(req, "INVALID_ACTION_TOKEN"),
                        denied_subject=req.subject,
                    )
                )
            self._in_flight_action_tokens.add(req.action_token)
            reserved_action_token = req.action_token

        def _release_action_token() -> None:
            nonlocal reserved_action_token
            if reserved_action_token is not None:
                self._in_flight_action_tokens.discard(reserved_action_token)
                reserved_action_token = None

        def _consume_action_token() -> None:
            nonlocal reserved_action_token
            if reserved_action_token is not None:
                self._action_tokens.pop(reserved_action_token, None)
                self._in_flight_action_tokens.discard(reserved_action_token)
                reserved_action_token = None

        try:
            if req.delegation is not None and not self._valid_delegation(req.delegation, req, cap):
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(req, "INVALID_DELEGATION"),
                        denied_subject=req.subject,
                    )
                )

            errors = validate_schema(req.input, cap.input_schema)
            if errors:
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(req, "INVALID_INPUT"),
                        denied_subject=req.subject,
                    )
                )

            auth_req = AuthorizationRequest(
                request_id=req.request_id,
                subject=req.subject,
                operation=operation,
                resource=ResourceRef(id=cap.id, version=cap.version),
                scope=req.scope,
                proposed_input=req.input,
                purpose=purpose,
                context=req.context,
            )
            decision = await self.authorize(auth_req)
            used_grant = self._delegations.get(req.delegation.id) if req.delegation is not None else None
            if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and req.subject.authenticated:
                candidates: list[DelegationGrant] = []
                if req.delegation is not None:
                    if self._valid_delegation(req.delegation, req, cap):
                        stored = self._delegations.get(req.delegation.id)
                        if stored is not None:
                            candidates.append(stored)
                else:
                    candidates.extend(self._active_delegations_for(req.subject.id, cap.id, operation, purpose, req.scope))
                used_grant = None
                for candidate in candidates:
                    delegated_dec = self._resolve_delegated_decision_sync(candidate, auth_req, decision)
                    if delegated_dec is not None:
                        used_grant = candidate
                        decision = delegated_dec
                        break

            if decision.effect != "allow":
                if req.request_id and req.subject.authenticated:
                    mem_prepared = self._prepared.get(req.request_id)
                    if (
                        mem_prepared is not None
                        and mem_prepared.subject_id == req.subject.id
                        and mem_prepared.capability_id == cap.id
                        and mem_prepared.decision.policy_version != self.policy.version()
                    ):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=provenance,
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=self._denial(req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            )
                        )
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=decision,
                        denied_subject=req.subject,
                    )
                )

            # Check idempotency cache BEFORE prepared-consumption rejection so prepared+idempotent retries succeed cleanly
            idemp_key = f"{req.subject.id}:{cap.id}:{req.idempotency_key}" if req.idempotency_key else None
            if idemp_key is not None:
                prior = self._idempotency.get(idemp_key)
                if prior is not None:
                    if prior.input_hash is not None and not hashes_match(prior.input_hash, base_input_hash):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=provenance,
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=Decision(
                                    request_id=decision.request_id,
                                    effect="deny",
                                    reason_code="IDEMPOTENCY_KEY_CONFLICT",
                                    matched_policies=list(decision.matched_policies),
                                    obligations=copy.deepcopy(decision.obligations),
                                    policy_version=decision.policy_version,
                                    expires_at=decision.expires_at,
                                ),
                                denied_subject=req.subject,
                            )
                        )
                    req_bound_hash = (
                        canonical_confirmation_hash({**base_binding, "requestId": req.request_id}, self._confirmation_key)
                        if req.request_id
                        else base_input_hash
                    )
                    retry_hash = (
                        req_bound_hash
                        if (req.confirmation is not None and hashes_match(req.confirmation.input_hash, req_bound_hash))
                        else base_input_hash
                    )
                    if self.requires_confirmation(cap, decision) and not await self._verify_confirmation(
                        req.confirmation, retry_hash, req, cap, decision
                    ):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=provenance,
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=retry_hash,
                                decision=Decision(
                                    request_id=decision.request_id,
                                    effect="deny",
                                    reason_code="CONFIRMATION_REQUIRED",
                                    matched_policies=list(decision.matched_policies),
                                    obligations=copy.deepcopy(decision.obligations),
                                    policy_version=decision.policy_version,
                                    expires_at=decision.expires_at,
                                ),
                                denied_subject=req.subject,
                            )
                        )
                    _consume_action_token()
                    return ExecuteWithResult(receipt=prior.receipt, result=prior.result)
                in_flight = self._in_flight_idempotency.get(idemp_key)
                if in_flight is not None:
                    if not hashes_match(in_flight.input_hash, base_input_hash):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=provenance,
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=Decision(
                                    request_id=decision.request_id,
                                    effect="deny",
                                    reason_code="IDEMPOTENCY_KEY_CONFLICT",
                                    matched_policies=list(decision.matched_policies),
                                    obligations=copy.deepcopy(decision.obligations),
                                    policy_version=decision.policy_version,
                                    expires_at=decision.expires_at,
                                ),
                                denied_subject=req.subject,
                            )
                        )
                    _consume_action_token()
                    return await in_flight.task

            bound_prepared_request_id: str | None = None
            has_prepared_binding = False
            now_ms = dt_to_epoch_ms(self._clock())

            if req.request_id:
                if req.request_id in self._consumed_prepared_ids:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=provenance,
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=base_input_hash,
                            decision=self._denial(req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        )
                    )
                req_bound_hash = canonical_confirmation_hash({**base_binding, "requestId": req.request_id}, self._confirmation_key)
                mem_prepared = self._prepared.get(req.request_id)
                if mem_prepared is not None:
                    has_prepared_binding = True
                    bound_prepared_request_id = req.request_id
                    expected_confirm_hash = mem_prepared.input_hash
                    if (
                        mem_prepared.decision.policy_version != self.policy.version()
                        or mem_prepared.subject_id != req.subject.id
                        or mem_prepared.capability_id != cap.id
                        or not hashes_match(mem_prepared.input_hash, req_bound_hash)
                        or mem_prepared.expires_at <= now_ms
                    ):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=provenance,
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=req_bound_hash,
                                decision=self._denial(req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            )
                        )
                elif self._persistence is not None:
                    try:
                        persisted_prepared = await self._persistence.prepared_action(req.request_id)
                    except Exception as exc:
                        logger.error("Grantbound persistence prepared_action lookup failed: %s", exc)
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=provenance,
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=req_bound_hash,
                                decision=self._denial(req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            )
                        )
                    if persisted_prepared is not None:
                        has_prepared_binding = True
                        bound_prepared_request_id = req.request_id
                        persisted_hash = str(persisted_prepared.get("inputHash", ""))
                        expected_confirm_hash = persisted_hash
                        raw_exp = persisted_prepared.get("expiresAt")
                        exp_ms = parse_timestamp_ms(raw_exp) if raw_exp is not None else math.inf
                        hash_matches_prepared = hashes_match(persisted_hash, req_bound_hash) or hashes_match(persisted_hash, base_input_hash)
                        if (
                            persisted_prepared.get("policyVersion") != self.policy.version()
                            or bool(persisted_prepared.get("consumedAt"))
                            or persisted_prepared.get("subjectId") != req.subject.id
                            or persisted_prepared.get("capabilityId") != cap.id
                            or not hash_matches_prepared
                            or (not math.isfinite(exp_ms) and raw_exp is not None)
                            or exp_ms <= now_ms
                        ):
                            return ExecuteWithResult(
                                receipt=await self._record_denied(
                                    actor=actor,
                                    on_behalf_of=obo,
                                    provenance=provenance,
                                    capability=cap.id,
                                    operation=operation,
                                    resource_refs=refs,
                                    input_hash=req_bound_hash,
                                    decision=self._denial(req, "PREPARED_DECISION_STALE"),
                                    denied_subject=req.subject,
                                )
                            )
            elif req.confirmation is not None:
                supplied_hash = req.confirmation.input_hash
                if supplied_hash in self._consumed_prepared_hashes:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=provenance,
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=supplied_hash,
                            decision=self._denial(req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        )
                    )
                mapped_id = self._prepared_by_hash.get(supplied_hash)
                if mapped_id is not None:
                    mem_prepared = self._prepared.get(mapped_id)
                    if (
                        mem_prepared is None
                        or mapped_id in self._consumed_prepared_ids
                        or mem_prepared.decision.policy_version != self.policy.version()
                        or mem_prepared.subject_id != req.subject.id
                        or mem_prepared.capability_id != cap.id
                        or not hashes_match(mem_prepared.base_input_hash, base_input_hash)
                        or mem_prepared.expires_at <= now_ms
                    ):
                        reason = (
                            "PREPARED_DECISION_STALE"
                            if (
                                mem_prepared is None
                                or mapped_id in self._consumed_prepared_ids
                                or mem_prepared.decision.policy_version != self.policy.version()
                                or mem_prepared.expires_at <= now_ms
                            )
                            else "CONFIRMATION_REQUIRED"
                        )
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=provenance,
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=self._denial(req, reason),
                                denied_subject=req.subject,
                            )
                        )
                    has_prepared_binding = True
                    bound_prepared_request_id = mapped_id
                    expected_confirm_hash = mem_prepared.input_hash
                elif self._persistence is not None and hasattr(self._persistence, "prepared_action_by_input_hash"):
                    try:
                        persisted_by_hash = await self._persistence.prepared_action_by_input_hash(supplied_hash)
                    except Exception:
                        persisted_by_hash = None
                    if persisted_by_hash is not None:
                        raw_exp = persisted_by_hash.get("expiresAt")
                        exp_ms = parse_timestamp_ms(raw_exp) if raw_exp is not None else math.inf
                        if (
                            bool(persisted_by_hash.get("consumedAt"))
                            or persisted_by_hash.get("policyVersion") != self.policy.version()
                            or exp_ms <= now_ms
                        ):
                            return ExecuteWithResult(
                                receipt=await self._record_denied(
                                    actor=actor,
                                    on_behalf_of=obo,
                                    provenance=provenance,
                                    capability=cap.id,
                                    operation=operation,
                                    resource_refs=refs,
                                    input_hash=base_input_hash,
                                    decision=self._denial(req, "PREPARED_DECISION_STALE"),
                                    denied_subject=req.subject,
                                )
                            )
                        p_req_id = str(persisted_by_hash["requestId"])
                        p_hash = str(persisted_by_hash.get("inputHash", ""))
                        req_bound = canonical_confirmation_hash({**base_binding, "requestId": p_req_id}, self._confirmation_key)
                        if (
                            persisted_by_hash.get("subjectId") != req.subject.id
                            or persisted_by_hash.get("capabilityId") != cap.id
                            or (not hashes_match(p_hash, req_bound) and not hashes_match(p_hash, base_input_hash))
                        ):
                            return ExecuteWithResult(
                                receipt=await self._record_denied(
                                    actor=actor,
                                    on_behalf_of=obo,
                                    provenance=provenance,
                                    capability=cap.id,
                                    operation=operation,
                                    resource_refs=refs,
                                    input_hash=base_input_hash,
                                    decision=self._denial(req, "CONFIRMATION_REQUIRED"),
                                    denied_subject=req.subject,
                                )
                            )
                        has_prepared_binding = True
                        bound_prepared_request_id = p_req_id
                        expected_confirm_hash = p_hash

            # Check confirmation BEFORE consuming rate_limit or budget_cap slots
            needs_confirm = self.requires_confirmation(cap, decision)
            if needs_confirm and not await self._verify_confirmation(
                req.confirmation, expected_confirm_hash, req, cap, decision
            ):
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=Decision(
                            request_id=decision.request_id,
                            effect="deny",
                            reason_code="CONFIRMATION_REQUIRED",
                            matched_policies=list(decision.matched_policies),
                            obligations=copy.deepcopy(decision.obligations),
                            policy_version=decision.policy_version,
                            expires_at=decision.expires_at,
                        ),
                        denied_subject=req.subject,
                    )
                )

            ok_quota, quota_reason, pending_rl, pending_b = self._evaluate_quotas(
                req.subject.id, cap.id, decision.obligations, req.context
            )
            if not ok_quota:
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=Decision(
                            request_id=decision.request_id,
                            effect="deny",
                            reason_code=quota_reason or "RATE_LIMIT_EXCEEDED",
                            matched_policies=list(decision.matched_policies),
                            obligations=copy.deepcopy(decision.obligations),
                            policy_version=decision.policy_version,
                            expires_at=decision.expires_at,
                        ),
                        denied_subject=req.subject,
                    )
                )

            # Consume prepared binding (or unprepared confirmation hash) BEFORE dispatching handler
            if bound_prepared_request_id is not None and has_prepared_binding:
                if bound_prepared_request_id in self._consumed_prepared_ids:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=provenance,
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=expected_confirm_hash,
                            decision=self._denial(req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        )
                    )
                self._prepared.pop(bound_prepared_request_id, None)
                if self._prepared_by_hash.get(expected_confirm_hash) == bound_prepared_request_id:
                    del self._prepared_by_hash[expected_confirm_hash]
                _add_bounded(self._consumed_prepared_ids, bound_prepared_request_id, MAX_CONSUMED_PREPARED)
                _add_bounded(self._consumed_prepared_hashes, expected_confirm_hash, MAX_CONSUMED_PREPARED)
                if self._persistence is not None and hasattr(self._persistence, "consume_prepared_action"):
                    try:
                        consumed = await self._persistence.consume_prepared_action(bound_prepared_request_id)
                        if consumed is False:
                            return ExecuteWithResult(
                                receipt=await self._record_denied(
                                    actor=actor,
                                    on_behalf_of=obo,
                                    provenance=provenance,
                                    capability=cap.id,
                                    operation=operation,
                                    resource_refs=refs,
                                    input_hash=expected_confirm_hash,
                                    decision=self._denial(req, "PREPARED_DECISION_STALE"),
                                    denied_subject=req.subject,
                                )
                            )
                    except Exception as exc:
                        logger.error("Grantbound persistence consume_prepared_action failed: %s", exc)
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=provenance,
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=expected_confirm_hash,
                                decision=self._denial(req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            )
                        )
            elif needs_confirm and req.confirmation is not None:
                if req.confirmation.input_hash in self._consumed_prepared_hashes:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=provenance,
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=expected_confirm_hash,
                            decision=self._denial(req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        )
                    )
                _add_bounded(self._consumed_prepared_hashes, req.confirmation.input_hash, MAX_CONSUMED_PREPARED)

            _consume_action_token()
            self._commit_quotas(pending_rl, pending_b)

            delegation_chain = self._delegation_chain_for(used_grant) if used_grant is not None else None
            approved_by = req.confirmation.confirmed_by if req.confirmation is not None else None
            redact_fields = [p for ob in decision.obligations if ob.get("type") == "redact" for p in ob.get("fields", [])]

            async def _run_execution() -> ExecuteWithResult:
                try:
                    exec_ctx = ExecutionContext(
                        req.context,
                        request_id=decision.request_id,
                        idempotency_key=req.idempotency_key,
                        actor_id=req.subject.id,
                        signal=req.signal,
                        on_progress=req.on_progress,
                    )
                    assert cap.handler is not None
                    raw_result = await maybe_await(cap.handler(req.input, exec_ctx))
                    if self._validate_outputs and raw_result is not None:
                        out_errors = validate_schema(raw_result, cap.output_schema)
                        if out_errors:
                            raise ValueError(f"GB_INVALID_OUTPUT:{';'.join(out_errors)}")
                    result = redact_value(raw_result, redact_fields) if (redact_fields and raw_result is not None) else raw_result
                    result_summary = self._summarize_result(
                        ResultSummaryContext(operation=operation, capability=cap.id, status="succeeded", result=result)
                    )
                    receipt = await self._record(
                        status="succeeded",
                        actor=actor,
                        on_behalf_of=obo,
                        delegation_chain=delegation_chain,
                        approved_by=approved_by,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=decision,
                        reversible_by=cap.reverse_capability if cap.reversibility != "irreversible" else None,
                        result_summary=result_summary,
                    )
                    if idemp_key is not None:
                        _set_bounded(
                            self._idempotency,
                            idemp_key,
                            _IdempotencyEntry(input_hash=base_input_hash, receipt=receipt, result=result),
                            MAX_IDEMPOTENCY_ENTRIES,
                        )
                    return ExecuteWithResult(receipt=receipt, result=result)
                except Exception as exc:
                    err_result = {"error": str(exc) if isinstance(exc, Exception) else "unknown error"}
                    failed_dec = Decision(
                        request_id=decision.request_id,
                        effect=decision.effect,
                        reason_code="HANDLER_FAILED",
                        matched_policies=list(decision.matched_policies),
                        obligations=copy.deepcopy(decision.obligations),
                        policy_version=decision.policy_version,
                        expires_at=decision.expires_at,
                    )
                    receipt = await self._record(
                        status="failed",
                        actor=actor,
                        on_behalf_of=obo,
                        delegation_chain=delegation_chain,
                        approved_by=approved_by,
                        provenance=provenance,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=failed_dec,
                        result_summary=self._summarize_result(
                            ResultSummaryContext(operation=operation, capability=cap.id, status="failed", result=err_result)
                        ),
                    )
                    return ExecuteWithResult(receipt=receipt, result=err_result)
                finally:
                    if idemp_key is not None:
                        self._in_flight_idempotency.pop(idemp_key, None)

            if idemp_key is not None:
                task = asyncio.create_task(_run_execution())
                self._in_flight_idempotency[idemp_key] = _InFlightIdempotency(input_hash=base_input_hash, task=task)
                return await task
            return await _run_execution()
        finally:
            _release_action_token()

    async def execute(
        self,
        request: ExecutionRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Receipt:
        return (await self.execute_with_result(request, **kwargs)).receipt

    async def delegate(
        self,
        *,
        from_subject: Subject,
        to_subject: Subject,
        capability: str,
        operations: Sequence[Operation],
        expires_in_ms: int | float,
        scope: Scope | None = None,
        purpose: str | None = None,
        context: RequestContext | None = None,
        parent_grant_id: str | None = None,
        max_depth: int = 0,
        enforce_attenuation: bool = False,
        obligations: Sequence[Obligation] | None = None,
    ) -> DelegationGrant:
        eval_ctx: RequestContext = dict(context or {})
        if purpose is not None:
            eval_ctx["purpose"] = purpose
        actor = _receipt_actor(from_subject)
        prov = eval_ctx.get("provenance")

        if not from_subject.authenticated:
            await self._record_denied(
                actor=actor,
                provenance=prov,
                capability=capability,
                operation="delegate",
                resource_refs=[ResourceRef(id=capability)],
                decision=Decision(
                    request_id=self._nonce(),
                    effect="deny",
                    reason_code="NO_ACCOUNT",
                    matched_policies=[],
                    obligations=[],
                    policy_version=self.policy.version(),
                ),
                denied_subject=from_subject,
            )
            raise PermissionError("GB_NOT_AUTHORIZED:NO_ACCOUNT")
        if not _is_finite_number(expires_in_ms) or expires_in_ms <= 0:
            raise ValueError("GB_INVALID_INPUT:INVALID_EXPIRES_IN_MS")
        if not isinstance(operations, (list, tuple)) or len(operations) == 0 or not all(is_known_operation(op) for op in operations):
            raise ValueError("GB_INVALID_INPUT:INVALID_OPERATIONS")
        if not _is_int_strict(max_depth) or int(max_depth) < 0 or int(max_depth) > 32:
            raise ValueError("GB_INVALID_INPUT:INVALID_MAX_DEPTH")
        requested_max_depth = int(max_depth)

        res = self._resources.get(capability)
        if res is None and "*" not in capability:
            raise KeyError("GB_RESOURCE_NOT_FOUND")
        target_ref = ResourceRef(id=res.id, version=res.version) if res is not None else ResourceRef(id=capability)
        expires_at_ms = dt_to_epoch_ms(self._clock()) + int(expires_in_ms)
        inherited_obligations: list[Obligation] | None = copy.deepcopy(list(obligations)) if obligations is not None else None

        def _append_obligations(obs: Sequence[Obligation]) -> None:
            nonlocal inherited_obligations
            if not obs:
                return
            inherited_obligations = [*(inherited_obligations or []), *copy.deepcopy(list(obs))]

        decision_for_receipt = Decision(
            request_id=self._nonce(),
            effect="allow",
            reason_code="ALLOWED",
            matched_policies=[],
            obligations=[],
            policy_version=self.policy.version(),
        )

        async def _deny_and_raise(reason_code: str, decision_override: Decision | None = None) -> None:
            dec = decision_override or Decision(
                request_id=self._nonce(),
                effect="deny",
                reason_code=reason_code,
                matched_policies=[],
                obligations=[],
                policy_version=self.policy.version(),
            )
            await self._record_denied(
                actor=actor,
                provenance=prov,
                capability=capability,
                operation="delegate",
                resource_refs=[ResourceRef(id=capability)],
                decision=dec,
                denied_subject=from_subject,
            )
            raise PermissionError(f"GB_NOT_AUTHORIZED:{reason_code}")

        if parent_grant_id is not None:
            parent = self._delegations.get(parent_grant_id)
            if parent is None or parent.to_subject.id != from_subject.id or not self._is_delegation_chain_valid(parent):
                await _deny_and_raise("INVALID_PARENT_GRANT")
            assert parent is not None
            parent_depth = parent.max_depth or 0
            if parent_depth <= 0 or requested_max_depth >= parent_depth or requested_max_depth < 0:
                await _deny_and_raise("DELEGATION_DEPTH_EXCEEDED")
            if not is_pattern_subset_of(parent.capability, capability):
                await _deny_and_raise("ATTENUATION_VIOLATION")
            if not all(op in parent.operations for op in operations):
                await _deny_and_raise("ATTENUATION_VIOLATION")
            parent_exp_ms = parse_timestamp_ms(parent.expires_at)
            if not math.isfinite(parent_exp_ms) or expires_at_ms > parent_exp_ms:
                await _deny_and_raise("ATTENUATION_VIOLATION")
            if parent.purpose and purpose != parent.purpose:
                await _deny_and_raise("ATTENUATION_VIOLATION")
            if parent.scope and not _matches_scope(parent.scope, scope):
                await _deny_and_raise("ATTENUATION_VIOLATION")
            sub_del_req = AuthorizationRequest(
                subject=from_subject,
                operation="delegate",
                resource=target_ref,
                purpose=purpose,
                scope=scope,
                context=eval_ctx,
            )
            sub_del_auth = await self.authorize(sub_del_req)
            if sub_del_auth.reason_code in ("EXPLICIT_DENY", "SENSITIVITY_CEILING_EXCEEDED"):
                await _deny_and_raise(sub_del_auth.reason_code, sub_del_auth)
            sub_escalate = self._escalate_rules_for(sub_del_req)
            if parent.obligations:
                inherited_obligations = [*copy.deepcopy(parent.obligations), *(inherited_obligations or [])]
            _append_obligations(sub_del_auth.obligations)
            for rule in sub_escalate:
                _append_obligations(rule.obligations or [])
            decision_for_receipt = Decision(
                request_id=sub_del_auth.request_id,
                effect="allow",
                reason_code="DELEGATED_ALLOW",
                matched_policies=list(
                    dict.fromkeys([f"delegation:{parent.id}", *sub_del_auth.matched_policies, *(r.id for r in sub_escalate)])
                ),
                obligations=copy.deepcopy(inherited_obligations or []),
                policy_version=sub_del_auth.policy_version,
                expires_at=sub_del_auth.expires_at,
            )
        else:
            d = await self.authorize(
                AuthorizationRequest(
                    subject=from_subject,
                    operation="delegate",
                    resource=target_ref,
                    purpose=purpose,
                    scope=scope,
                    context=eval_ctx,
                )
            )
            if d.effect != "allow":
                await _deny_and_raise(d.reason_code, d)
            _append_obligations(d.obligations)
            decision_for_receipt = d
            if self._strict_delegation or enforce_attenuation:
                for op in operations:
                    check = await self.authorize(
                        AuthorizationRequest(
                            subject=from_subject,
                            operation=op,
                            resource=target_ref,
                            purpose=purpose,
                            scope=scope,
                            context=eval_ctx,
                        )
                    )
                    if check.effect != "allow":
                        await _deny_and_raise(
                            f"ATTENUATION_VIOLATION:{op}",
                            Decision(
                                request_id=check.request_id,
                                effect=check.effect,
                                reason_code=f"ATTENUATION_VIOLATION:{op}",
                                matched_policies=list(check.matched_policies),
                                obligations=copy.deepcopy(check.obligations),
                                policy_version=check.policy_version,
                                expires_at=check.expires_at,
                            ),
                        )
                    _append_obligations(check.obligations)

        self._prune_expired_delegations()
        deduped_ops = list(dict.fromkeys(operations))
        grant = _clone_delegation(
            DelegationGrant(
                id=self._nonce(),
                from_subject=from_subject,
                to_subject=to_subject,
                capability=capability,
                operations=deduped_ops,
                scope=scope,
                purpose=purpose,
                expires_at=to_iso_ms(epoch_ms_to_dt(expires_at_ms)),
                parent_grant_id=parent_grant_id,
                max_depth=requested_max_depth,
                obligations=inherited_obligations,
            )
        )
        if self._persistence is not None:
            await self._persistence.append_delegation(grant)
        self._delegations[grant.id] = grant
        await self._record(
            status="succeeded",
            actor=actor,
            provenance=prov,
            capability=grant.capability,
            operation="delegate",
            resource_refs=[ResourceRef(id=grant.capability)],
            decision=decision_for_receipt,
            result_summary={"grantId": grant.id, "to": grant.to_subject.id, "operations": list(grant.operations)},
        )
        self._emit_view_invalidation(
            ViewInvalidationEvent(
                type="grant_added",
                policy_version=self.policy.version(),
                grant_id=grant.id,
                subject_id=grant.to_subject.id,
                resource_id=grant.capability,
                at=to_iso_ms(self._clock()),
            )
        )
        return _clone_delegation(grant)

    def revoke_grant(self, grant_id: str) -> _AwaitableVoid:
        """Revoke a delegation grant and cascade-revoke all descendants. Updates memory synchronously and returns an awaitable for durable persistence."""
        to_revoke: set[str] = {grant_id}
        added = True
        while added:
            added = False
            for g in self._delegations.values():
                if g.parent_grant_id and g.parent_grant_id in to_revoke and g.id not in to_revoke:
                    to_revoke.add(g.id)
                    added = True

        revoked_entries: list[tuple[str, DelegationGrant | None]] = []
        for gid in to_revoke:
            existing = self._delegations.pop(gid, None)
            revoked_entries.append((gid, existing))

        if any(existing is not None for _, existing in revoked_entries):
            self.policy.bump_revision()

        now_iso = to_iso_ms(self._clock())
        for gid, existing in revoked_entries:
            self._emit_view_invalidation(
                ViewInvalidationEvent(
                    type="grant_revoked",
                    policy_version=self.policy.version(),
                    grant_id=gid,
                    subject_id=existing.to_subject.id if existing is not None else None,
                    resource_id=existing.capability if existing is not None else None,
                    at=now_iso,
                )
            )

        if self._persistence is None:
            return _AwaitableVoid(None)

        persist = self._persistence

        async def _persist_revoke() -> None:
            for gid, _ in revoked_entries:
                await persist.revoke_grant(gid)

        return _AwaitableVoid(_persist_revoke())

    async def reverse(
        self,
        receipt_id: str,
        *,
        subject: Subject,
        context: RequestContext | None = None,
        capability: str | None = None,
        idempotency_key: str | None = None,
        purpose: str | None = None,
        scope: Scope | None = None,
        confirmation: Confirmation | Mapping[str, Any] | None = None,
        action_token: str | None = None,
        delegation: DelegationGrant | Mapping[str, Any] | None = None,
    ) -> Receipt:
        ctx = dict(context or {})
        original: Receipt | None = None
        if self._persistence is not None and hasattr(self._persistence, "receipt_by_id"):
            original = await self._persistence.receipt_by_id(receipt_id)
        if original is None:
            try:
                original = next((r for r in self.receipts.all() if r.id == receipt_id), None)
            except Exception:
                original = None
        if original is None and self._persistence is not None:
            persisted = await self._persistence.receipts()
            original = next((r for r in persisted if r.id == receipt_id), None)

        req_for_denial = ExecutionRequest(
            subject=subject,
            capability=capability or (original.reversible_by if original and original.reversible_by else "unknown"),
            input={"receiptId": receipt_id},
            context=ctx,
        )

        if original is None or not original.reversible_by:
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=capability or "unknown",
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "RECEIPT_NOT_REVERSIBLE"),
                denied_subject=subject,
            )
        if capability is not None and capability != original.reversible_by:
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=capability,
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "REVERSAL_CAPABILITY_MISMATCH"),
                denied_subject=subject,
            )
        if receipt_id in self._reversed_receipts or bool(original.reversed_at):
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=original.reversible_by,
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "RECEIPT_ALREADY_REVERSED"),
                denied_subject=subject,
            )
        if not subject.authenticated:
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=original.reversible_by,
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "NO_ACCOUNT"),
                denied_subject=subject,
            )
        if original.actor.id != subject.id:
            can_inspect = await self.authorize(
                AuthorizationRequest(
                    subject=subject,
                    operation="read",
                    resource=ResourceRef(id=original.capability),
                    context=ctx,
                )
            )
            if can_inspect.effect != "allow":
                return await self._record_denied(
                    actor=_receipt_actor(subject),
                    capability=original.reversible_by,
                    operation="execute",
                    input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                    decision=self._denial(req_for_denial, "NOT_AUTHORIZED_TO_REVERSE"),
                    denied_subject=subject,
                )

        # Synchronously claim in-process lock, then atomically claim DB row BEFORE dispatching reversal capability
        if receipt_id in self._reversed_receipts:
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=original.reversible_by,
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "RECEIPT_ALREADY_REVERSED"),
                denied_subject=subject,
            )
        self._reversed_receipts.add(receipt_id)
        reversed_at = to_iso_ms(self._clock())
        claimed_in_persistence = False
        if self._persistence is not None and hasattr(self._persistence, "mark_receipt_reversed"):
            claimed = await self._persistence.mark_receipt_reversed(receipt_id, reversed_at)
            if claimed is False:
                self._reversed_receipts.discard(receipt_id)
                return await self._record_denied(
                    actor=_receipt_actor(subject),
                    capability=original.reversible_by,
                    operation="execute",
                    input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                    decision=self._denial(req_for_denial, "RECEIPT_ALREADY_REVERSED"),
                    denied_subject=subject,
                )
            claimed_in_persistence = True

        result = await self.execute(
            subject=subject,
            capability=original.reversible_by,
            input={"receiptId": receipt_id, "original": original.result_summary},
            scope=scope,
            purpose=purpose,
            idempotency_key=idempotency_key,
            confirmation=confirmation,
            action_token=action_token,
            delegation=delegation,
            context={**ctx, "purpose": purpose or "reverse"},
        )
        if result.status != "succeeded":
            self._reversed_receipts.discard(receipt_id)
            if claimed_in_persistence and self._persistence is not None and hasattr(self._persistence, "unmark_receipt_reversed"):
                try:
                    await self._persistence.unmark_receipt_reversed(receipt_id)
                except Exception:
                    pass
        else:
            original.reversed_at = reversed_at
        return result

    def confirm(
        self,
        token: str,
        input_value: Any,
        subject_id: str,
        approver_subject: Subject | None = None,
        *,
        audience: str | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
        request_id: str | None = None,
    ) -> Confirmation:
        action = self._action_tokens.get(token)
        if action is None or action.expires_at <= dt_to_epoch_ms(self._clock()):
            raise ValueError("INVALID_ACTION_TOKEN")
        if action.policy_version != self.policy.version():
            raise ValueError("INVALID_ACTION_TOKEN")
        if audience is not None and action.audience != audience:
            raise ValueError("INVALID_ACTION_TOKEN")
        if action.subject_id != subject_id:
            if (
                approver_subject is None
                or approver_subject.id != subject_id
                or not approver_subject.authenticated
                or approver_subject.type != "user"
            ):
                raise ValueError("INVALID_ACTION_TOKEN")
        cap = self._capabilities.get(action.capability)
        binding: dict[str, Any] = {
            "capability": action.capability,
            "operation": cap.operation if cap is not None else "execute",
            "input": input_value,
            "policyVersion": action.policy_version,
            "subjectId": action.subject_id,
        }
        if scope is not None:
            binding["scope"] = scope
        if purpose is not None:
            binding["purpose"] = purpose
        if request_id is not None:
            binding["requestId"] = request_id
        return Confirmation(
            input_hash=canonical_confirmation_hash(binding, self._confirmation_key),
            confirmed_by=subject_id,
            approver_subject=approver_subject,
        )

    async def subscribe(
        self,
        *,
        subject: Subject,
        resource: str,
        events: Sequence[str],
        scope: Scope | None = None,
        context: RequestContext | None = None,
    ) -> Subscription:
        res = self._resources.get(resource)
        if res is None:
            raise KeyError("GB_RESOURCE_NOT_FOUND")
        ctx = dict(context or {})
        decision = self._authorize_read_or_delegated_sync(subject, res, ctx, scope)
        if decision.effect != "allow":
            raise PermissionError(f"GB_NOT_AUTHORIZED:{decision.reason_code}")
        subs = self._subscriptions.setdefault(resource, [])
        active = _ActiveSubscription(
            subject=subject,
            resource=resource,
            events=list(events),
            scope=scope,
            context=ctx,
            decision=decision,
        )
        subs.append(active)

        def _on(event: Literal["event", "access_removed"], callback: Callable[[ResourceEvent], None]) -> None:
            if active.closed:
                return
            if event == "event" and callback not in active.event_callbacks:
                active.event_callbacks.append(callback)
            elif event == "access_removed" and callback not in active.access_removed_callbacks:
                active.access_removed_callbacks.append(callback)

        def _close() -> None:
            active.closed = True
            active.event_callbacks.clear()
            active.access_removed_callbacks.clear()
            if active in subs:
                subs.remove(active)
            if not subs and resource in self._subscriptions:
                del self._subscriptions[resource]

        return Subscription(on=_on, close=_close)

    def publish(self, event: ResourceEvent | Mapping[str, Any]) -> None:
        ev = (
            event
            if isinstance(event, ResourceEvent)
            else ResourceEvent(
                resource=ResourceRef.from_dict(event["resource"]),
                type=str(event["type"]),
                data=event.get("data"),
            )
        )
        subs = self._subscriptions.get(ev.resource.id)
        if not subs:
            return
        res = self._resources.get(ev.resource.id)
        for sub in list(subs):
            if sub.closed:
                if sub in subs:
                    subs.remove(sub)
                continue
            next_dec = (
                self._authorize_read_or_delegated_sync(sub.subject, res, sub.context, sub.scope)
                if res is not None
                else None
            )
            if next_dec is None or next_dec.effect != "allow":
                self._revoke_subscription(sub, subs, ev.resource.id)
                continue
            sub.decision = next_dec
            if sub.events and "*" not in sub.events and ev.type not in sub.events:
                continue
            redact_fields = [p for ob in sub.decision.obligations if ob.get("type") == "redact" for p in ob.get("fields", [])]
            delivered = (
                ResourceEvent(resource=ev.resource, type=ev.type, data=redact_value(ev.data, redact_fields))
                if (redact_fields and ev.data is not None)
                else ev
            )
            for cb in list(sub.event_callbacks):
                cb(delivered)
        if not subs and ev.resource.id in self._subscriptions:
            del self._subscriptions[ev.resource.id]

    def _valid_delegation(self, grant: DelegationGrant, request: ExecutionRequest, cap: Capability) -> bool:
        purpose = request.purpose if request.purpose is not None else request.context.get("purpose")
        return (
            request.subject.authenticated
            and self._is_delegation_chain_valid(grant)
            and grant.to_subject.id == request.subject.id
            and matches_resource_pattern(grant.capability, cap.id)
            and cap.operation in grant.operations
            and (not grant.purpose or grant.purpose == purpose)
            and _matches_scope(grant.scope, request.scope)
        )

    def _denial(self, request: ExecutionRequest, reason_code: str) -> Decision:
        return Decision(
            request_id=request.request_id or self._nonce(),
            effect="deny",
            reason_code=reason_code,
            matched_policies=[],
            obligations=[],
            policy_version=self.policy.version(),
        )

    def _should_write_denied(self, ctx: DeniedReceiptContext) -> bool:
        setting = self._write_denied_receipts
        if setting is False:
            return False
        if callable(setting):
            return bool(setting(ctx))
        return True

    async def _finalize_and_append_receipt(self, receipt: Receipt) -> None:
        if hasattr(self.receipts, "append_with_signer") and callable(self.receipts.append_with_signer):
            await self.receipts.append_with_signer(receipt, self._sign_receipt)
            return
        if self._sign_receipt is not None:
            receipt.signature = await maybe_await(self._sign_receipt(receipt))
        await self.receipts.append(receipt)

    async def _record_denied(
        self,
        *,
        actor: ActorRef,
        capability: str,
        decision: Decision,
        operation: Operation | None = None,
        on_behalf_of: ActorRef | None = None,
        provenance: list[str] | None = None,
        resource_refs: list[ResourceRef] | None = None,
        input_hash: str | None = None,
        denied_subject: Subject | None = None,
    ) -> Receipt:
        receipt = Receipt(
            id=self._nonce(),
            status="denied",
            actor=actor,
            on_behalf_of=on_behalf_of,
            provenance=provenance,
            capability=capability,
            operation=operation,
            resource_refs=resource_refs,
            input_hash=input_hash,
            decision=decision,
            created_at=to_iso_ms(self._clock()),
        )
        if self._should_write_denied(
            DeniedReceiptContext(
                operation=receipt.operation or "execute",
                capability=receipt.capability,
                actor=receipt.actor,
                reason_code=receipt.decision.reason_code,
                subject=denied_subject,
            )
        ):
            try:
                await self._finalize_and_append_receipt(receipt)
            except Exception as exc:
                logger.error("Grantbound denied-receipt write failed: %s", exc)
        return receipt

    async def _record(
        self,
        *,
        status: ReceiptStatus,
        actor: ActorRef,
        capability: str,
        decision: Decision,
        operation: Operation | None = None,
        on_behalf_of: ActorRef | None = None,
        delegation_chain: list[str] | None = None,
        approved_by: str | None = None,
        provenance: list[str] | None = None,
        resource_refs: list[ResourceRef] | None = None,
        input_hash: str | None = None,
        reversible_by: str | None = None,
        result_summary: Any = None,
    ) -> Receipt:
        receipt = Receipt(
            id=self._nonce(),
            status=status,
            actor=actor,
            on_behalf_of=on_behalf_of,
            delegation_chain=delegation_chain,
            approved_by=approved_by,
            provenance=provenance,
            capability=capability,
            operation=operation,
            resource_refs=resource_refs,
            input_hash=input_hash,
            decision=decision,
            reversible_by=reversible_by,
            result_summary=result_summary,
            created_at=to_iso_ms(self._clock()),
        )
        await self._finalize_and_append_receipt(receipt)
        return receipt


# ---------------------------------------------------------------------------
# Factory Functions, Conditions, Obligations
# ---------------------------------------------------------------------------


def create_grantbound(**kwargs: Any) -> Grantbound:
    return Grantbound(**kwargs)


def deny_by_default(**kwargs: Any) -> Grantbound:
    """Create a Grantbound instance making the deny-by-default guarantee explicit."""
    return create_grantbound(**kwargs)


def verify_action_token(view: AuthorizedView, token: str) -> AuthorizedCapability | None:
    return next((cap for cap in view.capabilities if cap.action_token == token), None)


def subject(subject_id: str, attributes: Mapping[str, Any] | None = None, authenticated: bool = True) -> Subject:
    if subject_id.startswith("agent:"):
        stype: SubjectType = "agent"
    elif subject_id.startswith("service:"):
        stype = "service"
    elif subject_id.startswith("group:"):
        stype = "group"
    else:
        stype = "user"
    return Subject(id=subject_id, type=stype, authenticated=authenticated, attributes=dict(attributes or {}))


def resource(resource_id: str, version: str = "1.0") -> ResourceRef:
    return ResourceRef(id=resource_id, version=version)


def capability(capability_id: str) -> ResourceRef:
    return ResourceRef(id=capability_id)


def define_capability(
    *,
    id: str,
    operation: Operation,
    version: str = "1.0",
    sensitivity: Sensitivity = "confidential",
    schema: JsonSchema | None = None,
    input_schema: JsonSchema | None = None,
    output_schema: JsonSchema | None = None,
    side_effects: Sequence[str] = (),
    risk: Risk | None = None,
    confirmation: ConfirmationMode | None = None,
    idempotency: IdempotencyMode = "none",
    reversibility: ReversibilityMode = "irreversible",
    handler: Callable[[Any, ExecutionContext], Any],
    description: str | None = None,
    owner: str | None = None,
    metadata: dict[str, Any] | None = None,
    provenance_tags: list[str] | None = None,
    reverse_capability: str | None = None,
    ui_hints: UiHints | Mapping[str, Any] | None = None,
) -> Capability:
    is_delete = operation == "delete"
    hints = UiHints.from_dict(ui_hints) if ui_hints is not None else None
    return Capability(
        id=id,
        type="capability",
        version=version,
        sensitivity=sensitivity,
        description=description,
        schema=dict(schema) if schema is not None else {"type": "object"},
        owner=owner,
        metadata=metadata,
        provenance_tags=provenance_tags,
        operation=operation,
        input_schema=dict(input_schema) if input_schema is not None else {"type": "object"},
        output_schema=dict(output_schema) if output_schema is not None else {"type": "object"},
        side_effects=list(side_effects),
        risk=risk if risk is not None else ("high" if is_delete else "medium"),
        confirmation=confirmation if confirmation is not None else ("explicit" if is_delete else "none"),
        idempotency=idempotency,
        reversibility=reversibility,
        reverse_capability=reverse_capability,
        ui_hints=hints,
        handler=handler,
    )


def in_memory_receipts() -> MemoryReceiptSink:
    return MemoryReceiptSink()


class _ConditionsNamespace:
    @staticmethod
    def subject_is(subject_id: str) -> Condition:
        return lambda req: req.subject.id == subject_id

    @staticmethod
    def role_is(role: str) -> Condition:
        return lambda req: (
            req.subject.attributes.get("role") == role
            or (isinstance(req.subject.attributes.get("roles"), list) and role in req.subject.attributes["roles"])
        )

    @staticmethod
    def owner_is_subject(owner: str) -> Condition:
        return lambda req: owner == req.subject.id

    @staticmethod
    def resource_in_workspace(workspace: str) -> Condition:
        return lambda req: (
            (req.scope is not None and req.scope.get("workspace") == workspace)
            or req.context.get("workspace") == workspace
            or req.context.get("workspaceId") == workspace
        )

    @staticmethod
    def fields_within(fields: Sequence[str]) -> Condition:
        allowed = set(fields)

        def _check(req: AuthorizationRequest) -> bool:
            requested = req.context.get("fields")
            if requested is None and req.scope is not None:
                requested = req.scope.get("fields")
            return isinstance(requested, list) and all(str(f) in allowed for f in requested)

        return _check

    @staticmethod
    def purpose_is(purpose: str) -> Condition:
        return lambda req: req.purpose == purpose

    @staticmethod
    def approval_present(approval: str) -> Condition:
        return lambda req: req.context.get("approval") == approval or req.context.get("approvalId") == approval

    @staticmethod
    def time_between(start_hour: int, end_hour: int) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            raw_now = req.context.get("now")
            now = _as_utc(raw_now) if isinstance(raw_now, datetime) else _utc_now()
            hour = now.hour
            if start_hour <= end_hour:
                return start_hour <= hour < end_hour
            return hour >= start_hour or hour < end_hour

        return _check

    @staticmethod
    def device_trust_at_least(level: float) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            v = req.context.get("deviceTrust", req.context.get("device_trust"))
            return _is_finite_number(v) and v >= 0 and v >= level

        return _check

    @staticmethod
    def mfa_recent(max_age_ms: float) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            v = req.context.get("mfaAgeMs", req.context.get("mfa_age_ms"))
            return _is_finite_number(v) and 0 <= v <= max_age_ms

        return _check

    @staticmethod
    def recipient_count_at_most(max_count: int) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            if not isinstance(req.proposed_input, Mapping):
                return False
            recips = req.proposed_input.get("recipients")
            return isinstance(recips, list) and len(recips) <= max_count

        return _check

    @staticmethod
    def amount_at_most(max_amount: float) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            if not isinstance(req.proposed_input, Mapping):
                return False
            v = req.proposed_input.get("amount")
            return _is_finite_number(v) and 0 <= v <= max_amount

        return _check

    @staticmethod
    def domain_is(domain: str) -> Condition:
        return lambda req: isinstance(req.proposed_input, Mapping) and req.proposed_input.get("domain") == domain

    @staticmethod
    def query_contains_no_secrets(patterns: Sequence[str] = ("password", "token", "secret")) -> Condition:
        lowered = [p.lower() for p in patterns]

        def _check(req: AuthorizationRequest) -> bool:
            try:
                serialized = json.dumps(
                    {"proposedInput": req.proposed_input, "context": req.context},
                    default=lambda v: str(v.value) if isinstance(v, BigIntValue) else str(v),
                ).lower()
                return all(pat not in serialized for pat in lowered)
            except Exception:
                return False

        return _check

    @staticmethod
    def input_field_equals(field_name: str, expected: Any) -> Condition:
        return lambda req: isinstance(req.proposed_input, Mapping) and _strict_eq(req.proposed_input.get(field_name), expected)

    @staticmethod
    def input_prefix(field_name: str, prefix: str) -> DeclarativeCondition:
        return {"field": f"input.{field_name}", "op": "prefix", "value": prefix}

    @staticmethod
    def input_eq(field_name: str, value: Any) -> DeclarativeCondition:
        return {"field": f"input.{field_name}", "op": "eq", "value": value}

    @staticmethod
    def provenance_absent(tag: str) -> DeclarativeCondition:
        return {"field": "context.provenance", "op": "absent", "value": tag}

    @staticmethod
    def provenance_present(tag: str) -> DeclarativeCondition:
        return {"field": "context.provenance", "op": "present", "value": tag}


conditions = _ConditionsNamespace()


def require_confirmation(mode: ConfirmationMode = "explicit") -> Obligation:
    return {"type": "require_confirmation", "mode": mode}


def write_receipt() -> Obligation:
    return {"type": "write_receipt"}


def redact(fields: Sequence[str]) -> Obligation:
    return {"type": "redact", "fields": list(fields)}


def preview_changes() -> Obligation:
    return {"type": "preview_changes"}


def require_human_review() -> Obligation:
    return {"type": "human_review"}


def rate_limit(max_calls: int, window_ms: int) -> Obligation:
    return {"type": "rate_limit", "maxCalls": max_calls, "windowMs": window_ms}


def budget_cap(max_units: int, window_ms: int | None = None) -> Obligation:
    out: Obligation = {"type": "budget_cap", "maxUnits": max_units}
    if window_ms is not None:
        out["windowMs"] = window_ms
    return out


# ---------------------------------------------------------------------------
# MCP Server Profile (JSON-RPC 2.0)
# ---------------------------------------------------------------------------


class MCPRequest(TypedDict, total=False):
    jsonrpc: Literal["2.0"]
    id: str | int
    method: str
    params: dict[str, Any]


class MCPResponse(TypedDict, total=False):
    jsonrpc: Literal["2.0"]
    id: str | int
    result: Any
    error: dict[str, Any]


@dataclass
class MCPPrompt:
    name: str
    get: Callable[[dict[str, Any], Subject], Any]
    description: str | None = None
    arguments: list[dict[str, Any]] | None = None


def _sanitize_mcp_context(raw: Any) -> RequestContext:
    out: RequestContext = {}
    if isinstance(raw, Mapping):
        if isinstance(raw.get("purpose"), str):
            out["purpose"] = raw["purpose"]
        if isinstance(raw.get("channel"), str):
            out["channel"] = raw["channel"]
    return out


def _sanitize_mcp_confirmation(raw: Any) -> Confirmation | None:
    if not isinstance(raw, Mapping):
        return None
    ih = raw.get("inputHash", raw.get("input_hash"))
    cb = raw.get("confirmedBy", raw.get("confirmed_by"))
    if not isinstance(ih, str) or not isinstance(cb, str):
        return None
    # Never trust wire-supplied approverSubject; hosts must verify approvals via resolve_confirmation.
    return Confirmation(input_hash=ih, confirmed_by=cb)


_GB_ERROR_PATTERN = re.compile(r"^GB_[A-Z0-9_]+(?::[^\r\n]*)?$")


def _sanitize_mcp_error(error: BaseException) -> str:
    msg = str(error)
    if _GB_ERROR_PATTERN.match(msg):
        return msg[:200]
    return "Request failed"


def _sanitize_receipt_for_wire(receipt: Receipt, expose_policy_metadata: bool) -> dict[str, Any]:
    raw = receipt.to_dict()
    if expose_policy_metadata:
        return raw
    raw["decision"] = {
        **raw["decision"],
        "matchedPolicies": [],
        "policyVersion": "redacted",
    }
    return raw


_OPEN_WORLD_RE = re.compile(r"external|network|email|http|webhook|send|publish", re.IGNORECASE)


def _mcp_annotations_for(cap: AuthorizedCapability) -> dict[str, bool]:
    is_read_only = cap.operation in ("read", "discover", "inspect")
    is_destructive = cap.operation == "delete" or cap.risk in ("high", "critical")
    is_idempotent = is_read_only or len(cap.side_effects) == 0
    open_world_hint = any(_OPEN_WORLD_RE.search(se) for se in cap.side_effects)
    return {
        "readOnlyHint": is_read_only,
        "destructiveHint": is_destructive,
        "idempotentHint": is_idempotent,
        "openWorldHint": open_world_hint,
    }


class MCPServer:
    def __init__(
        self,
        *,
        grantbound: Grantbound,
        name: str,
        authenticate: Callable[[dict[str, Any]], Union[Subject, Awaitable[Subject]]] | None = None,
        resolve_context: Callable[[dict[str, Any], Subject, RequestContext], Union[RequestContext, Awaitable[RequestContext]]] | None = None,
        resolve_scope: Callable[[dict[str, Any], Subject, Scope | None], Union[Scope | None, Awaitable[Scope | None]]] | None = None,
        resolve_confirmation: Callable[[dict[str, Any], Subject, Confirmation | None], Union[Confirmation | None, Awaitable[Confirmation | None]]] | None = None,
        on_resource_event: Callable[[dict[str, Any]], None] | None = None,
        prompts: Sequence[MCPPrompt] | None = None,
        expose_policy_metadata: bool = False,
        require_explicit_prompt_policy: bool = False,
        list_discoverable_tools: bool = False,
    ) -> None:
        self._grantbound = grantbound
        self._name = name
        self._authenticate = authenticate
        self._resolve_context = resolve_context
        self._resolve_scope = resolve_scope
        self._resolve_confirmation = resolve_confirmation
        self._on_resource_event = on_resource_event
        self._prompts = list(prompts or [])
        self._expose_policy_metadata = expose_policy_metadata
        self._require_explicit_prompt_policy = require_explicit_prompt_policy
        self._list_discoverable_tools = list_discoverable_tools
        self._active_subscriptions: dict[str, tuple[str, str, Subscription]] = {}

    def _prompt_resource_id(self, prompt_name: str) -> str | None:
        if self._grantbound.get_resource(f"prompt:{prompt_name}") is not None:
            return f"prompt:{prompt_name}"
        if self._grantbound.get_resource(prompt_name) is not None:
            return prompt_name
        return None

    async def handle(self, request: Mapping[str, Any]) -> dict[str, Any]:
        req_id = request.get("id")
        method = str(request.get("method", ""))
        try:
            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}
            if method == "notifications/initialized":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}

            params = dict(request.get("params") or {})
            if self._authenticate is not None:
                subject_value = await maybe_await(self._authenticate(dict(request)))
            else:
                subject_value = Subject(id="anonymous", type="service", authenticated=False, attributes={})

            client_ctx = _sanitize_mcp_context(params.get("context"))
            context = (
                await maybe_await(self._resolve_context(dict(request), subject_value, client_ctx))
                if self._resolve_context is not None
                else client_ctx
            )
            raw_scope_val = params.get("scope")
            raw_scope: Scope | None = dict(raw_scope_val) if isinstance(raw_scope_val, Mapping) else None
            scope: Scope | None = (
                await maybe_await(self._resolve_scope(dict(request), subject_value, raw_scope))
                if self._resolve_scope is not None
                else None
            )
            now = _utc_now()
            session = {
                "id": str(uuid.uuid4()),
                "subject": subject_value.to_dict(),
                "purpose": context.get("purpose"),
                "transport": "stdio" if context.get("channel") == "stdio" else "streamable_http",
                "policyVersion": self._grantbound.policy.version(),
                "createdAt": to_iso_ms(now),
                "expiresAt": to_iso_ms(now + timedelta(hours=24)),
            }

            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "serverInfo": {"name": self._name, "version": "0.5.0"},
                        "capabilities": {
                            "resources": {"subscribe": True},
                            "tools": {"listChanged": True},
                            "prompts": {"listChanged": False},
                        },
                        "_grantbound": {"session": session, "operations": list(OPERATIONS)},
                    },
                }

            if method == "resources/list":
                discovered = await self._grantbound.discover(
                    subject=subject_value, scope=scope, purpose=context.get("purpose"), context=context
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"resources": [r.to_dict() for r in discovered]},
                }

            if method == "resources/prepare":
                uri = str(params.get("uri") or "")
                rid = re.sub(r"^grantbound://", "", uri)
                raw_query = params.get("query")
                query = dict(raw_query) if isinstance(raw_query, Mapping) else None
                raw_fields = params.get("fields")
                fields = [f for f in raw_fields if isinstance(f, str)] if isinstance(raw_fields, list) else None
                prepared_read = await self._grantbound.prepare_read(
                    subject=subject_value,
                    resource=rid,
                    query=query,
                    fields=fields,
                    scope=scope,
                    purpose=context.get("purpose"),
                    context=context,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "requestId": prepared_read.request.request_id,
                        "inputHash": prepared_read.input_hash,
                        "requiresConfirmation": prepared_read.requires_confirmation,
                        "obligations": prepared_read.obligations,
                    },
                }

            if method == "resources/read":
                uri = str(params.get("uri") or "")
                rid = re.sub(r"^grantbound://", "", uri)
                raw_query = params.get("query")
                query = dict(raw_query) if isinstance(raw_query, Mapping) else None
                raw_fields = params.get("fields")
                fields = [f for f in raw_fields if isinstance(f, str)] if isinstance(raw_fields, list) else None
                wire_confirmation = _sanitize_mcp_confirmation(params.get("confirmation"))
                confirmation = (
                    await maybe_await(self._resolve_confirmation(dict(request), subject_value, wire_confirmation))
                    if self._resolve_confirmation is not None
                    else wire_confirmation
                )
                raw_rid = params.get("requestId")
                request_id = raw_rid if isinstance(raw_rid, str) and raw_rid else None
                read_res = await self._grantbound.read(
                    request_id=request_id,
                    subject=subject_value,
                    resource=rid,
                    query=query,
                    fields=fields,
                    scope=scope,
                    purpose=context.get("purpose"),
                    confirmation=confirmation,
                    delegation=params.get("delegation"),
                    context=context,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "items": read_res.items,
                        "receiptId": read_res.receipt_id,
                        "provenanceTags": read_res.provenance_tags,
                    },
                }

            if method == "resources/templates/list":
                view = await self._grantbound.project(subject=subject_value, scope=scope, context=context, issue_tokens=False)
                templates = [
                    {"uriTemplate": f"grantbound://{r.ref.id}", "name": r.ref.id, "schema": r.schema}
                    for r in view.resources
                    if r.visibility in ("inspectable", "readable", "usable")
                ]
                return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": templates}}

            if method == "tools/list":
                view = await self._grantbound.project(
                    subject=subject_value, goal=str(params.get("goal") or ""), scope=scope, context=context
                )
                tools: list[dict[str, Any]] = [
                    {
                        "name": c.id,
                        "description": c.description or f"{c.id} ({c.risk} risk)",
                        "inputSchema": c.input_schema,
                        "annotations": _mcp_annotations_for(c),
                        "_grantbound": {**c.to_dict(), "callable": True},
                    }
                    for c in view.capabilities
                ]
                if self._list_discoverable_tools:
                    seen = {c.id for c in view.capabilities}
                    for cap in self._grantbound.list_capabilities():
                        if cap.id in seen:
                            continue
                        if self._grantbound.is_discoverable_sync(cap, subject_value, context):
                            tools.append(
                                {
                                    "name": cap.id,
                                    "description": cap.description or f"{cap.id} ({cap.risk} risk)",
                                    "inputSchema": cap.input_schema,
                                    "_grantbound": {
                                        "id": cap.id,
                                        "operation": cap.operation,
                                        "risk": cap.risk,
                                        "confirmation": cap.confirmation,
                                        "callable": False,
                                    },
                                }
                            )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

            if method == "tools/prepare":
                name = str(params.get("name") or "")
                args = params.get("arguments")
                if args is None:
                    args = {}
                prepared = await self._grantbound.prepare(
                    subject=subject_value,
                    capability=name,
                    input=args,
                    scope=scope,
                    purpose=context.get("purpose"),
                    context=context,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "requestId": prepared.request.request_id,
                        "inputHash": prepared.input_hash,
                        "requiresConfirmation": prepared.requires_confirmation,
                        "preview": prepared.preview.to_dict(),
                        "obligations": prepared.obligations,
                    },
                }

            if method == "tools/call":
                name = str(params.get("name") or "")
                args = params.get("arguments")
                if args is None:
                    args = {}
                wire_confirmation = _sanitize_mcp_confirmation(params.get("confirmation"))
                confirmation = (
                    await maybe_await(self._resolve_confirmation(dict(request), subject_value, wire_confirmation))
                    if self._resolve_confirmation is not None
                    else wire_confirmation
                )
                raw_ik = params.get("idempotencyKey")
                idempotency_key = raw_ik if isinstance(raw_ik, str) and raw_ik else None
                raw_at = params.get("actionToken")
                action_token = raw_at if isinstance(raw_at, str) else None
                raw_rid = params.get("requestId")
                request_id = raw_rid if isinstance(raw_rid, str) and raw_rid else None
                exec_res = await self._grantbound.execute_with_result(
                    request_id=request_id,
                    subject=subject_value,
                    capability=name,
                    input=args,
                    scope=scope,
                    purpose=context.get("purpose"),
                    context=context,
                    confirmation=confirmation,
                    idempotency_key=idempotency_key,
                    action_token=action_token,
                    delegation=params.get("delegation"),
                )
                wire_receipt = _sanitize_receipt_for_wire(exec_res.receipt, self._expose_policy_metadata)
                structured: dict[str, Any] = {"receipt": wire_receipt}
                if exec_res.result is not None:
                    structured["result"] = exec_res.result
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": exec_res.receipt.status != "succeeded",
                        "content": [{"type": "text", "text": json.dumps(wire_receipt, separators=(",", ":"))}],
                        "structuredContent": structured,
                    },
                }

            if method == "prompts/list":
                visible: list[dict[str, Any]] = []
                for prompt in self._prompts:
                    res_id = self._prompt_resource_id(prompt.name)
                    if res_id is not None:
                        d = await self._grantbound.authorize(
                            subject=subject_value,
                            operation="discover",
                            resource=ResourceRef(id=res_id),
                            scope=scope,
                            purpose=context.get("purpose"),
                            context=context,
                        )
                        if d.effect != "allow":
                            continue
                    elif self._require_explicit_prompt_policy:
                        d = await self._grantbound.authorize(
                            subject=subject_value,
                            operation="discover",
                            resource=ResourceRef(id=f"prompt:{prompt.name}"),
                            scope=scope,
                            purpose=context.get("purpose"),
                            context=context,
                        )
                        if d.effect != "allow":
                            continue
                    elif not subject_value.authenticated:
                        continue
                    visible.append(
                        _strip_none(
                            {
                                "name": prompt.name,
                                "description": prompt.description,
                                "arguments": prompt.arguments,
                            }
                        )
                    )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": visible}}

            if method == "prompts/get":
                prompt_name = str(params.get("name") or "")
                prompt = next((p for p in self._prompts if p.name == prompt_name), None)
                if prompt is None:
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Prompt not found"}}
                res_id = self._prompt_resource_id(prompt.name)
                prompt_decision: Decision
                if res_id is not None:
                    sim = await self._grantbound.simulate(
                        subject=subject_value,
                        operation="read",
                        resource=ResourceRef(id=res_id),
                        scope=scope,
                        purpose=context.get("purpose"),
                        context=context,
                    )
                    prompt_decision = sim.decision
                    if prompt_decision.effect != "allow":
                        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": f"GB_NOT_AUTHORIZED:{prompt_decision.reason_code}"}}
                elif self._require_explicit_prompt_policy:
                    sim = await self._grantbound.simulate(
                        subject=subject_value,
                        operation="read",
                        resource=ResourceRef(id=f"prompt:{prompt.name}"),
                        scope=scope,
                        purpose=context.get("purpose"),
                        context=context,
                    )
                    prompt_decision = sim.decision
                    if prompt_decision.effect != "allow":
                        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": f"GB_NOT_AUTHORIZED:{prompt_decision.reason_code}"}}
                elif not subject_value.authenticated:
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "GB_NOT_AUTHORIZED:NO_ACCOUNT"}}
                else:
                    prompt_decision = Decision(
                        request_id=str(uuid.uuid4()),
                        effect="allow",
                        reason_code="ALLOWED",
                        matched_policies=[],
                        obligations=[],
                        policy_version=self._grantbound.policy.version(),
                    )
                prompt_args = params.get("arguments")
                result = await maybe_await(prompt.get(dict(prompt_args) if isinstance(prompt_args, Mapping) else {}, subject_value))
                cap_label = res_id or f"prompt:{prompt.name}"
                await self._grantbound.receipts.append(
                    Receipt(
                        id=str(uuid.uuid4()),
                        status="succeeded",
                        actor=_receipt_actor(subject_value),
                        provenance=context.get("provenance"),
                        capability=cap_label,
                        operation="read",
                        resource_refs=[ResourceRef(id=cap_label)],
                        decision=prompt_decision,
                        created_at=to_iso_ms(_utc_now()),
                    )
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "resources/subscribe":
                if len(self._active_subscriptions) >= MAX_MCP_SUBSCRIPTIONS:
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "GB_SUBSCRIPTION_LIMIT_REACHED"}}
                uri = str(params.get("uri") or "")
                resource_id = re.sub(r"^grantbound://", "", uri)
                raw_events = params.get("events")
                events = list(raw_events) if isinstance(raw_events, list) else ["updated"]
                sub = await self._grantbound.subscribe(
                    subject=subject_value, resource=resource_id, events=events, scope=scope, context=context
                )
                sub_id = str(uuid.uuid4())
                self._active_subscriptions[sub_id] = (subject_value.id, resource_id, sub)

                def _on_ev(ev: ResourceEvent, sid: str = sub_id, rid: str = resource_id, subj_id: str = subject_value.id) -> None:
                    if self._on_resource_event is not None:
                        self._on_resource_event(
                            {"subscriptionId": sid, "subjectId": subj_id, "uri": f"grantbound://{rid}", "event": ev}
                        )

                def _on_removed(ev: ResourceEvent, sid: str = sub_id, rid: str = resource_id, subj_id: str = subject_value.id) -> None:
                    self._active_subscriptions.pop(sid, None)
                    if self._on_resource_event is not None:
                        self._on_resource_event(
                            {"subscriptionId": sid, "subjectId": subj_id, "uri": f"grantbound://{rid}", "event": ev}
                        )

                sub.on("event", _on_ev)
                sub.on("access_removed", _on_removed)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"subscribed": True, "subscriptionId": sub_id, "close": callable(sub.close)},
                }

            if method == "resources/unsubscribe":
                sub_id = params.get("subscriptionId") if isinstance(params.get("subscriptionId"), str) else None
                raw_uri = params.get("uri")
                uri_id = re.sub(r"^grantbound://", "", raw_uri) if isinstance(raw_uri, str) else None
                closed = 0
                if sub_id is not None:
                    entry = self._active_subscriptions.get(sub_id)
                    if entry is not None and entry[0] == subject_value.id:
                        entry[2].close()
                        del self._active_subscriptions[sub_id]
                        closed += 1
                elif uri_id is not None:
                    for sid, entry in list(self._active_subscriptions.items()):
                        if entry[0] == subject_value.id and entry[1] == uri_id:
                            entry[2].close()
                            del self._active_subscriptions[sid]
                            closed += 1
                return {"jsonrpc": "2.0", "id": req_id, "result": {"unsubscribed": closed > 0, "closed": closed}}

            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": _sanitize_mcp_error(exc)}}

    def close_all_subscriptions(self) -> None:
        for _, _, sub in self._active_subscriptions.values():
            sub.close()
        self._active_subscriptions.clear()


def create_mcp_server(
    *,
    grantbound: Grantbound,
    name: str,
    authenticate: Callable[[dict[str, Any]], Union[Subject, Awaitable[Subject]]] | None = None,
    resolve_context: Callable[[dict[str, Any], Subject, RequestContext], Union[RequestContext, Awaitable[RequestContext]]] | None = None,
    resolve_scope: Callable[[dict[str, Any], Subject, Scope | None], Union[Scope | None, Awaitable[Scope | None]]] | None = None,
    resolve_confirmation: Callable[[dict[str, Any], Subject, Confirmation | None], Union[Confirmation | None, Awaitable[Confirmation | None]]] | None = None,
    on_resource_event: Callable[[dict[str, Any]], None] | None = None,
    prompts: Sequence[MCPPrompt] | None = None,
    expose_policy_metadata: bool = False,
    require_explicit_prompt_policy: bool = False,
    list_discoverable_tools: bool = False,
) -> MCPServer:
    return MCPServer(
        grantbound=grantbound,
        name=name,
        authenticate=authenticate,
        resolve_context=resolve_context,
        resolve_scope=resolve_scope,
        resolve_confirmation=resolve_confirmation,
        on_resource_event=on_resource_event,
        prompts=prompts,
        expose_policy_metadata=expose_policy_metadata,
        require_explicit_prompt_policy=require_explicit_prompt_policy,
        list_discoverable_tools=list_discoverable_tools,
    )
