"""SCIM 2.0 provisioning (RFC 7643/7644): Users and Groups.

The identity provider calls these with an API key whose role is
``identity_provisioner``. Deactivating or deleting a user revokes that user's
credentials here at once, and with ``ACP_SCIM_ENFORCED`` an SSO user who is
not provisioned and active is refused.

Supported: create, read, replace, PATCH (add/replace/remove on the common
paths), delete, filter expressions (``acp.identity.scim_filter``) and Bulk
with ``bulkId`` references. Sorting and ETags are not.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.api.deps import get_container, get_session, require
from acp.api.routers._common import audit_admin
from acp.core.container import AppContainer
from acp.core.tenant import TenantContext
from acp.core.utils import new_id, utcnow
from acp.db.models import ApiKey, ScimGroup, ScimUser
from acp.identity import scim_filter

router = APIRouter(prefix="/scim/v2", tags=["scim"])

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
MEDIA = "application/scim+json"
BULK_REQUEST = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
BULK_RESPONSE = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"
BULK_MAX_OPERATIONS = 500
BULK_MAX_BYTES = 1024 * 1024
_MEMBER_PATH = re.compile(r'^members\[value\s+eq\s+"([^"]+)"\]$', re.IGNORECASE)

guard = require("scim.manage")


class ScimProblem(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None):
        self.status, self.detail, self.scim_type = status, detail, scim_type


def _ok(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, media_type=MEDIA)


def _error(exc: ScimProblem) -> JSONResponse:
    body = {"schemas": [ERROR_SCHEMA], "status": str(exc.status), "detail": exc.detail}
    if exc.scim_type:
        body["scimType"] = exc.scim_type
    return JSONResponse(body, status_code=exc.status, media_type=MEDIA)


def _handled(fn):
    """Run a handler body, turning ScimProblem into a SCIM error response."""
    try:
        return fn()
    except ScimProblem as exc:
        return _error(exc)


async def _json(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        body = None
    return body if isinstance(body, dict) else {}


def _meta(kind: str, row, request: Request) -> dict:
    base = str(request.base_url).rstrip("/")
    return {"resourceType": kind, "created": row.created_at.isoformat() + "Z",
            "lastModified": row.updated_at.isoformat() + "Z",
            "location": f"{base}/scim/v2/{kind}s/{row.id}"}


def _user(row: ScimUser, request: Request) -> dict:
    return {"schemas": [USER_SCHEMA], "id": row.id, "externalId": row.external_id,
            "userName": row.user_name, "displayName": row.display_name,
            "emails": row.emails or [], "active": row.active, "meta": _meta("User", row, request)}


def _group(row: ScimGroup, request: Request) -> dict:
    return {"schemas": [GROUP_SCHEMA], "id": row.id, "externalId": row.external_id,
            "displayName": row.display_name,
            "members": [{"value": m} for m in (row.members or [])],
            "meta": _meta("Group", row, request)}


def _listing(items: list[dict], start: int, count: int) -> JSONResponse:
    start = max(1, start)
    page = items[start - 1:start - 1 + max(0, count)]
    return _ok({"schemas": [LIST_SCHEMA], "totalResults": len(items), "startIndex": start,
                "itemsPerPage": len(page), "Resources": page})


def _filtered(items: list[dict], filter_: str | None) -> list[dict]:
    """The resources that satisfy a SCIM filter expression."""
    if not filter_:
        return items
    try:
        tree = scim_filter.parse(filter_)
    except scim_filter.FilterError as exc:
        raise ScimProblem(400, f"invalid filter: {exc}", "invalidFilter") from exc
    return [item for item in items if scim_filter.matches(tree, item)]


def _get(session: Session, model, tenant_id: str, rid: str):
    row = session.execute(select(model).where(model.id == rid,
                                              model.tenant_id == tenant_id)).scalars().first()
    if row is None:
        raise ScimProblem(404, "resource not found")
    return row


def _revoke_credentials(session: Session, tenant_id: str, user: ScimUser) -> int:
    """A deprovisioned user keeps no way in: revoke every key issued to them."""
    names = {user.user_name, user.external_id} - {""}
    keys = session.execute(select(ApiKey).where(
        ApiKey.tenant_id == tenant_id, ApiKey.principal.in_(names),
        ApiKey.revoked_at.is_(None))).scalars().all()
    for key in keys:
        key.revoked_at = utcnow()
    return len(keys)


def _apply_user(row: ScimUser, body: dict) -> None:
    if "userName" in body:
        if not body["userName"]:
            raise ScimProblem(400, "userName is required", "invalidValue")
        row.user_name = str(body["userName"])
    if "externalId" in body:
        row.external_id = str(body["externalId"] or "")
    if "displayName" in body:
        row.display_name = str(body["displayName"] or "")
    elif isinstance(body.get("name"), dict) and body["name"].get("formatted"):
        row.display_name = str(body["name"]["formatted"])
    if "emails" in body:
        row.emails = [e for e in (body["emails"] or []) if isinstance(e, dict)]
    if "active" in body:
        row.active = _bool(body["active"])
    row.updated_at = utcnow()


def _bool(value) -> bool:
    return value.strip().lower() == "true" if isinstance(value, str) else bool(value)


def _after_user_change(container, session, tenant, row: ScimUser, was_active: bool,
                       event: str) -> None:
    revoked = 0
    if was_active and not row.active:
        revoked = _revoke_credentials(session, tenant.tenant_id, row)
        event = "ScimUserDeactivated"
    audit_admin(container, session, tenant, event_type=event, action="scim.user",
                inputs={"id": row.id, "user_name": row.user_name, "active": row.active,
                        "credentials_revoked": revoked})


# ------------------------------------------------------------------ discovery

@router.get("/ServiceProviderConfig")
def service_provider_config(tenant: TenantContext = Depends(guard)):
    off = {"supported": False}
    return _ok({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                "patch": {"supported": True},
                "bulk": {"supported": True, "maxOperations": BULK_MAX_OPERATIONS,
                         "maxPayloadSize": BULK_MAX_BYTES},
                "filter": {"supported": True, "maxResults": 1000}, "changePassword": off,
                "sort": off, "etag": off,
                "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token",
                                           "description": "ACP API key, role "
                                                          "identity_provisioner"}]})


# ---------------------------------------------------------------------- users

@router.post("/Users")
async def create_user(request: Request, session: Session = Depends(get_session),
                      tenant: TenantContext = Depends(guard),
                      container: AppContainer = Depends(get_container)):
    body = await _json(request)

    def run():
        if not body.get("userName"):
            raise ScimProblem(400, "userName is required", "invalidValue")
        if session.execute(select(ScimUser).where(
                ScimUser.tenant_id == tenant.tenant_id,
                ScimUser.user_name == str(body["userName"]))).scalars().first():
            raise ScimProblem(409, "userName already exists", "uniqueness")
        row = ScimUser(id=new_id(), tenant_id=tenant.tenant_id, user_name="", emails=[])
        _apply_user(row, body)
        session.add(row)
        session.flush()
        _after_user_change(container, session, tenant, row, False, "ScimUserProvisioned")
        return _ok(_user(row, request), 201)

    return _handled(run)


@router.get("/Users")
def list_users(request: Request, filter: str | None = None, startIndex: int = 1,  # noqa: N803
               count: int = 100, session: Session = Depends(get_session),
               tenant: TenantContext = Depends(guard)):
    def run():
        rows = session.execute(select(ScimUser).where(ScimUser.tenant_id == tenant.tenant_id)
                               .order_by(ScimUser.created_at)).scalars().all()
        return _listing(_filtered([_user(r, request) for r in rows], filter), startIndex,
                        min(count, 1000))

    return _handled(run)


@router.get("/Users/{user_id}")
def get_user(user_id: str, request: Request, session: Session = Depends(get_session),
             tenant: TenantContext = Depends(guard)):
    return _handled(lambda: _ok(_user(_get(session, ScimUser, tenant.tenant_id, user_id),
                                      request)))


@router.put("/Users/{user_id}")
async def replace_user(user_id: str, request: Request, session: Session = Depends(get_session),
                       tenant: TenantContext = Depends(guard),
                       container: AppContainer = Depends(get_container)):
    body = await _json(request)

    def run():
        row = _get(session, ScimUser, tenant.tenant_id, user_id)
        was_active = row.active
        _apply_user(row, {"externalId": "", "displayName": "", "emails": [], "active": True,
                          **body})
        _after_user_change(container, session, tenant, row, was_active, "ScimUserUpdated")
        return _ok(_user(row, request))

    return _handled(run)


@router.patch("/Users/{user_id}")
async def patch_user(user_id: str, request: Request, session: Session = Depends(get_session),
                     tenant: TenantContext = Depends(guard),
                     container: AppContainer = Depends(get_container)):
    body = await _json(request)

    def run():
        row = _get(session, ScimUser, tenant.tenant_id, user_id)
        was_active = row.active
        for op in _operations(body):
            kind, path, value = op
            if kind == "remove":
                if path not in ("displayname", "externalid", "emails"):
                    raise ScimProblem(400, f"cannot remove {path}", "mutability")
                _apply_user(row, {{"displayname": "displayName", "externalid": "externalId",
                                   "emails": "emails"}[path]: None})
            elif path is None:
                if not isinstance(value, dict):
                    raise ScimProblem(400, "value must be an object", "invalidValue")
                _apply_user(row, value)
            else:
                names = {"username": "userName", "externalid": "externalId",
                         "displayname": "displayName", "emails": "emails", "active": "active",
                         "name.formatted": "displayName"}
                if path not in names:
                    raise ScimProblem(400, f"unsupported path {path}", "invalidPath")
                _apply_user(row, {names[path]: value})
        _after_user_change(container, session, tenant, row, was_active, "ScimUserUpdated")
        return _ok(_user(row, request))

    return _handled(run)


@router.delete("/Users/{user_id}")
def delete_user(user_id: str, session: Session = Depends(get_session),
                tenant: TenantContext = Depends(guard),
                container: AppContainer = Depends(get_container)):
    def run():
        row = _get(session, ScimUser, tenant.tenant_id, user_id)
        revoked = _revoke_credentials(session, tenant.tenant_id, row)
        for group in session.execute(select(ScimGroup).where(
                ScimGroup.tenant_id == tenant.tenant_id)).scalars():
            if row.id in (group.members or []):
                group.members = [m for m in group.members if m != row.id]
        audit_admin(container, session, tenant, event_type="ScimUserDeleted",
                    action="scim.user", inputs={"id": row.id, "user_name": row.user_name,
                                                "credentials_revoked": revoked})
        session.delete(row)
        return Response(status_code=204)

    return _handled(run)


# --------------------------------------------------------------------- groups

def _operations(body: dict) -> list[tuple[str, str | None, object]]:
    if PATCH_SCHEMA not in (body.get("schemas") or []):
        raise ScimProblem(400, "PatchOp schema required", "invalidSyntax")
    out = []
    for op in body.get("Operations") or []:
        kind = str(op.get("op", "")).lower()
        if kind not in ("add", "replace", "remove"):
            raise ScimProblem(400, f"unsupported op {kind!r}", "invalidSyntax")
        path = op.get("path")
        out.append((kind, path.lower() if isinstance(path, str) else None, op.get("value")))
    return out


def _member_ids(session: Session, tenant_id: str, value) -> list[str]:
    items = value if isinstance(value, list) else [value]
    ids = [str(i.get("value")) for i in items if isinstance(i, dict) and i.get("value")]
    if ids:
        known = set(session.execute(select(ScimUser.id).where(
            ScimUser.tenant_id == tenant_id, ScimUser.id.in_(ids))).scalars().all())
        missing = [i for i in ids if i not in known]
        if missing:
            raise ScimProblem(400, f"unknown member {missing[0]}", "invalidValue")
    return ids


def _apply_group(session: Session, tenant_id: str, row: ScimGroup, body: dict) -> None:
    if "displayName" in body:
        if not body["displayName"]:
            raise ScimProblem(400, "displayName is required", "invalidValue")
        row.display_name = str(body["displayName"])
    if "externalId" in body:
        row.external_id = str(body["externalId"] or "")
    if "members" in body:
        row.members = list(dict.fromkeys(_member_ids(session, tenant_id, body["members"] or [])))
    row.updated_at = utcnow()


def _audit_group(container, session, tenant, row: ScimGroup, event: str) -> None:
    # Group membership can grant roles, so every change is on the ledger.
    audit_admin(container, session, tenant, event_type=event, action="scim.group",
                inputs={"id": row.id, "display_name": row.display_name,
                        "members": list(row.members or [])})


@router.post("/Groups")
async def create_group(request: Request, session: Session = Depends(get_session),
                       tenant: TenantContext = Depends(guard),
                       container: AppContainer = Depends(get_container)):
    body = await _json(request)

    def run():
        if not body.get("displayName"):
            raise ScimProblem(400, "displayName is required", "invalidValue")
        if session.execute(select(ScimGroup).where(
                ScimGroup.tenant_id == tenant.tenant_id,
                ScimGroup.display_name == str(body["displayName"]))).scalars().first():
            raise ScimProblem(409, "displayName already exists", "uniqueness")
        row = ScimGroup(id=new_id(), tenant_id=tenant.tenant_id, display_name="", members=[])
        _apply_group(session, tenant.tenant_id, row, body)
        session.add(row)
        session.flush()
        _audit_group(container, session, tenant, row, "ScimGroupCreated")
        return _ok(_group(row, request), 201)

    return _handled(run)


@router.get("/Groups")
def list_groups(request: Request, filter: str | None = None, startIndex: int = 1,  # noqa: N803
                count: int = 100, session: Session = Depends(get_session),
                tenant: TenantContext = Depends(guard)):
    def run():
        rows = session.execute(select(ScimGroup).where(ScimGroup.tenant_id == tenant.tenant_id)
                               .order_by(ScimGroup.created_at)).scalars().all()
        return _listing(_filtered([_group(r, request) for r in rows], filter), startIndex,
                        min(count, 1000))

    return _handled(run)


@router.get("/Groups/{group_id}")
def get_group(group_id: str, request: Request, session: Session = Depends(get_session),
              tenant: TenantContext = Depends(guard)):
    return _handled(lambda: _ok(_group(_get(session, ScimGroup, tenant.tenant_id, group_id),
                                       request)))


@router.put("/Groups/{group_id}")
async def replace_group(group_id: str, request: Request,
                        session: Session = Depends(get_session),
                        tenant: TenantContext = Depends(guard),
                        container: AppContainer = Depends(get_container)):
    body = await _json(request)

    def run():
        row = _get(session, ScimGroup, tenant.tenant_id, group_id)
        _apply_group(session, tenant.tenant_id, row, {"externalId": "", "members": [], **body})
        _audit_group(container, session, tenant, row, "ScimGroupUpdated")
        return _ok(_group(row, request))

    return _handled(run)


@router.patch("/Groups/{group_id}")
async def patch_group(group_id: str, request: Request, session: Session = Depends(get_session),
                      tenant: TenantContext = Depends(guard),
                      container: AppContainer = Depends(get_container)):
    body = await _json(request)

    def run():
        row = _get(session, ScimGroup, tenant.tenant_id, group_id)
        members = list(row.members or [])
        for kind, path, value in _operations(body):
            single = _MEMBER_PATH.match(path or "")
            if kind == "remove" and single:
                members = [m for m in members if m.lower() != single.group(1)]
            elif path == "members":
                ids = _member_ids(session, tenant.tenant_id, value or [])
                if kind == "add":
                    members += ids
                elif kind == "replace":
                    members = ids
                else:
                    members = [m for m in members if m not in ids] if ids else []
            elif path is None and isinstance(value, dict) and kind != "remove":
                _apply_group(session, tenant.tenant_id, row, value)
                members = list(row.members or [])
            elif path in ("displayname", "externalid") and kind != "remove":
                _apply_group(session, tenant.tenant_id, row,
                             {"displayName" if path == "displayname" else "externalId": value})
            else:
                raise ScimProblem(400, f"unsupported operation on {path}", "invalidPath")
        row.members = list(dict.fromkeys(members))
        row.updated_at = utcnow()
        _audit_group(container, session, tenant, row, "ScimGroupUpdated")
        return _ok(_group(row, request))

    return _handled(run)


@router.delete("/Groups/{group_id}")
def delete_group(group_id: str, session: Session = Depends(get_session),
                 tenant: TenantContext = Depends(guard),
                 container: AppContainer = Depends(get_container)):
    def run():
        row = _get(session, ScimGroup, tenant.tenant_id, group_id)
        _audit_group(container, session, tenant, row, "ScimGroupDeleted")
        session.delete(row)
        return Response(status_code=204)

    return _handled(run)


# ----------------------------------------------------------------------- bulk

class _SubRequest:
    """What a resource handler needs from a request, for one bulk operation."""

    def __init__(self, parent: Request, data):
        self.base_url = parent.base_url
        self._data = data

    async def json(self):
        return self._data


_BULK_PATH = re.compile(r"^/(Users|Groups)(?:/([^/]+))?$")


def _resolve_bulk_ids(value, known: dict[str, str]):
    """Replace ``bulkId:<id>`` references with the ids created earlier in the request."""
    if isinstance(value, str) and value.startswith("bulkId:"):
        ref = value[len("bulkId:"):]
        if ref not in known:
            raise ScimProblem(409, f"bulkId {ref!r} does not refer to a resource created "
                                   "earlier in this request", "invalidValue")
        return known[ref]
    if isinstance(value, list):
        return [_resolve_bulk_ids(v, known) for v in value]
    if isinstance(value, dict):
        return {k: _resolve_bulk_ids(v, known) for k, v in value.items()}
    return value


@router.post("/Bulk")
async def bulk(request: Request, session: Session = Depends(get_session),
               tenant: TenantContext = Depends(guard),
               container: AppContainer = Depends(get_container)):
    """Several operations in one request (RFC 7644 section 3.7). Each operation
    succeeds or fails on its own; a failed one leaves nothing behind."""
    import json as _jsonlib

    raw = await request.body()
    if len(raw) > BULK_MAX_BYTES:
        return _error(ScimProblem(413, "bulk request is too large", "tooLarge"))
    try:
        body = _jsonlib.loads(raw)
    except ValueError:
        body = None
    if not isinstance(body, dict) or BULK_REQUEST not in (body.get("schemas") or []):
        return _error(ScimProblem(400, "BulkRequest schema required", "invalidSyntax"))
    operations = body.get("Operations")
    if not isinstance(operations, list) or not operations:
        return _error(ScimProblem(400, "Operations is required", "invalidSyntax"))
    if len(operations) > BULK_MAX_OPERATIONS:
        return _error(ScimProblem(413, f"at most {BULK_MAX_OPERATIONS} operations", "tooMany"))
    fail_on_errors = int(body.get("failOnErrors") or 0)

    handlers = {
        ("POST", "Users"): create_user, ("PUT", "Users"): replace_user,
        ("PATCH", "Users"): patch_user, ("DELETE", "Users"): delete_user,
        ("POST", "Groups"): create_group, ("PUT", "Groups"): replace_group,
        ("PATCH", "Groups"): patch_group, ("DELETE", "Groups"): delete_group,
    }
    known: dict[str, str] = {}
    results, errors = [], 0
    for op in operations:
        op = op if isinstance(op, dict) else {}
        method = str(op.get("method") or "").upper()
        entry: dict = {"method": method}
        if op.get("bulkId") is not None:
            entry["bulkId"] = str(op["bulkId"])
        savepoint = session.begin_nested()
        try:
            path = "/".join(_resolve_bulk_ids(part, known)
                            for part in str(op.get("path") or "").split("/"))
            m = _BULK_PATH.match(path)
            handler = handlers.get((method, m.group(1))) if m else None
            if handler is None:
                raise ScimProblem(400, f"unsupported bulk operation {method} {path}",
                                  "invalidPath")
            rid = m.group(2)
            if (method == "POST") == bool(rid):
                raise ScimProblem(400, "POST takes a collection path; other methods a resource",
                                  "invalidPath")
            if method == "POST" and "bulkId" not in entry:
                raise ScimProblem(400, "POST operations need a bulkId", "invalidValue")
            sub = _SubRequest(request, _resolve_bulk_ids(op.get("data") or {}, known))
            common = {"session": session, "tenant": tenant, "container": container}
            if method == "POST":
                response = await handler(sub, **common)
            elif method == "DELETE":
                response = handler(rid, **common)
            else:
                response = await handler(rid, sub, **common)
        except ScimProblem as exc:
            response = _error(exc)
        status = response.status_code
        entry["status"] = str(status)
        payload = _jsonlib.loads(response.body) if getattr(response, "body", b"") else None
        if status >= 400:
            savepoint.rollback()
            errors += 1
            entry["response"] = payload
        else:
            savepoint.commit()
            if isinstance(payload, dict) and payload.get("id"):
                entry["location"] = payload["meta"]["location"]
                if method == "POST":
                    known[entry["bulkId"]] = payload["id"]
            elif method == "DELETE":
                entry["location"] = f"{str(request.base_url).rstrip('/')}/scim/v2{path}"
        results.append(entry)
        if fail_on_errors and errors >= fail_on_errors:
            break
    return _ok({"schemas": [BULK_RESPONSE], "Operations": results})
