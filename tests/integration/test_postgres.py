"""Postgres-only guarantees: migrations, row-level security, ledger
immutability, and behaviour under concurrent writers.

Skipped unless ACP_TEST_POSTGRES_URL points at an EMPTY database the tests may
recreate, connecting as its owner, e.g.
    ACP_TEST_POSTGRES_URL=postgresql+psycopg://acp_owner@127.0.0.1:5432/acp_test
CI sets it (see .github/workflows/ci.yml).
"""

import os
import pathlib
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from tests.conftest import API_KEY, mk_agent, mk_tool

OWNER_URL = os.environ.get("ACP_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not OWNER_URL, reason="ACP_TEST_POSTGRES_URL not set")
ROOT = pathlib.Path(__file__).resolve().parents[2]


def _app_url() -> str:
    from sqlalchemy.engine import make_url

    return make_url(OWNER_URL).set(username="acp_app", password="acp_app_pw").render_as_string(
        hide_password=False)


@pytest.fixture()
def pg(monkeypatch):
    """Fresh schema via the real Alembic migrations + roles.sql."""
    from alembic.config import Config

    from acp.db import reset_db_cache
    from alembic import command

    owner = create_engine(OWNER_URL)
    with owner.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    monkeypatch.setenv("ACP_DATABASE_URL", OWNER_URL)
    import acp.core.config as config

    monkeypatch.setattr(config.settings, "database_url", OWNER_URL)
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    command.upgrade(cfg, "head")
    with owner.begin() as conn:
        conn.exec_driver_sql((ROOT / "infrastructure/postgres/roles.sql").read_text())
        conn.execute(text("ALTER ROLE acp_app PASSWORD 'acp_app_pw'"))
    reset_db_cache()
    yield owner
    reset_db_cache()
    owner.dispose()


@pytest.fixture()
def api(pg):
    """The API connected as the non-owner application role, schema from Alembic."""
    from acp.api.app import create_app
    from acp.core.config import Settings

    app = create_app(Settings(database_url=_app_url(), api_key=API_KEY, auto_migrate=False))
    with TestClient(app) as client:
        cache = {}

        def H(tenant="tenant-a", role="tenant_admin", principal=None):
            principal = principal or f"{role}@{tenant}"
            if (tenant, role, principal) not in cache:
                r = client.post("/api/v1/api-keys",
                                headers={"Authorization": f"Bearer {API_KEY}", "X-Tenant-ID": tenant},
                                json={"principal": principal, "role": role})
                assert r.status_code == 201, r.text
                cache[(tenant, role, principal)] = r.json()["api_key"]
            return {"Authorization": f"Bearer {cache[(tenant, role, principal)]}"}

        yield client, app, H


def test_posture_knows_which_role_rls_constrains(pg):
    from acp.db.guards import rls_effective

    with pg.connect() as conn:
        assert rls_effective(conn) is False  # owner bypasses RLS
    app_engine = create_engine(_app_url())
    with app_engine.connect() as conn:
        assert rls_effective(conn) is True
    app_engine.dispose()


def test_governed_pipeline_runs_as_app_role(api):
    client, _, H = api
    tool = mk_tool(client, H(), "mock_book_shipment", risk_class="high", metadata={"financial": True})
    agent = mk_agent(client, H(), "booker", [tool["id"]])
    r = client.post("/api/v1/tasks", headers=H(), json={
        "goal": "book a shipment with carrier", "agent_id": agent["id"]})
    task = client.post(f"/api/v1/tasks/{r.json()['id']}/execute", headers=H()).json()
    assert task["status"] == "awaiting_approval", task
    ap = task["approvals"][0]["id"]
    assert client.post(f"/api/v1/approvals/{ap}/approve", headers=H(), json={}).status_code == 403
    assert client.post(f"/api/v1/approvals/{ap}/approve", headers=H(role="approver"),
                       json={}).status_code == 200
    task = client.post(f"/api/v1/tasks/{task['id']}/execute", headers=H()).json()
    assert task["status"] == "completed", task
    v = client.get("/api/v1/audit/verify", headers=H()).json()
    assert v["ok"] is True and v["checked"] > 10


def test_rls_isolates_tenants_below_the_application(api):
    """Even a query with no WHERE tenant_id clause cannot cross tenants."""
    client, app, H = api
    mk_tool(client, H("tenant-a"), "mock_echo")
    mk_tool(client, H("tenant-b"), "mock_echo")
    engine = create_engine(_app_url())
    with engine.connect() as conn:
        # No tenant bound: nothing is visible at all.
        assert conn.execute(text("SELECT count(*) FROM tools")).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM audit_entries")).scalar() == 0
    with engine.begin() as conn:
        conn.execute(text("SELECT set_config('app.tenant_id', 'tenant-a', true)"))
        assert conn.execute(text("SELECT DISTINCT tenant_id FROM tools")).scalars().all() == ["tenant-a"]
        assert conn.execute(text("SELECT DISTINCT tenant_id FROM audit_entries")).scalars().all() == ["tenant-a"]
        # Cannot write a row into another tenant either.
        with pytest.raises(DBAPIError, match="row-level security"):
            conn.execute(text(
                "INSERT INTO budgets (id, tenant_id, scope, scope_id, \"limit\", created_at) "
                "VALUES ('x', 'tenant-b', 'tenant', 'tenant-b', 1, now())"))
    engine.dispose()
    # And through the API: tenant-b's tool id is simply not found for tenant-a.
    tb = client.get("/api/v1/tools", headers=H("tenant-b")).json()["items"][0]
    assert client.get(f"/api/v1/tools/{tb['id']}", headers=H("tenant-a")).status_code == 404


def test_ledger_cannot_be_rewritten_by_app_role_or_owner(api, pg):
    client, _, H = api
    mk_tool(client, H(), "mock_echo")
    app_engine = create_engine(_app_url())
    for stmt in ("UPDATE audit_entries SET result = 'forged'",
                 "DELETE FROM audit_entries", "TRUNCATE audit_entries"):
        with app_engine.begin() as conn, pytest.raises(DBAPIError, match="permission denied"):
            conn.execute(text("SELECT set_config('app.tenant_id', 'tenant-a', true)"))
            conn.execute(text(stmt))
    app_engine.dispose()
    # The owner has the privilege, but the triggers still refuse.
    for stmt in ("UPDATE audit_entries SET result = 'forged'",
                 "DELETE FROM audit_entries", "TRUNCATE audit_entries"):
        with pg.begin() as conn, pytest.raises(DBAPIError, match="append-only"):
            conn.execute(text(stmt))
    assert client.get("/api/v1/audit/verify", headers=H()).json()["ok"] is True


def test_concurrent_appends_do_not_fork_the_chain(pg):
    """Writers on several connections append to one tenant's chain at once."""
    from acp.db import bind_tenant
    from acp.db.models import AuditEntry
    from acp.governance.audit import AuditLedger

    engine = create_engine(_app_url(), pool_size=10)
    Session = sessionmaker(bind=engine)
    ledger = AuditLedger()
    errors = []

    def writer(n):
        try:
            for i in range(20):
                with Session() as s:
                    bind_tenant(s, "t1")
                    ledger.append(s, tenant_id="t1", event_type="E", actor={"w": n},
                                  action="a", inputs={"i": i})
                    s.commit()
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    with Session() as s:
        bind_tenant(s, "t1")
        seqs = s.query(AuditEntry.tenant_seq).order_by(AuditEntry.seq).all()
        assert [x[0] for x in seqs] == list(range(1, 161))
        result = ledger.verify(s, "t1")
        assert (result["ok"], result["checked"], result["first_break"]) == (True, 160, None)
    engine.dispose()


def test_budget_holds_under_concurrent_spend(api):
    """Check-then-spend is serialized on the budget row: no overspend."""
    client, _, H = api
    tool = mk_tool(client, H(), "mock_echo", cost_per_call=0.10)
    agent = mk_agent(client, H(), "a", [tool["id"]])
    client.post("/api/v1/budgets", headers=H(),
                json={"scope": "agent", "scope_id": agent["id"], "limit": 0.5})
    h, codes = H(), []

    def call():
        r = client.post(f"/api/v1/tools/{tool['id']}/invoke", headers=h,
                        json={"agent_id": agent["id"], "args": {}})
        codes.append(r.status_code)

    threads = [threading.Thread(target=call) for _ in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    spent = client.get(f"/api/v1/cost/summary?scope=agent&scope_id={agent['id']}", headers=h).json()
    assert spent["total"] <= 0.5 + 1e-9, (spent, codes)
    assert codes.count(200) == 4 and codes.count(403) == 8, codes  # 4 x 0.102 fits in 0.50


def test_enterprise_controls_work_under_rls_as_app_role(api):
    """Model inventory, SCIM, approval delegation, residency and the shared
    login throttle on the migrated Postgres schema, as the constrained role."""
    client, app, H = api
    boot = {"Authorization": f"Bearer {API_KEY}", "X-Tenant-ID": "tenant-a"}

    # model inventory: registered by one principal, approved by another
    m = client.post("/api/v1/models", headers=H(principal="alice"),
                    json={"provider": "mock", "name": "mock-llm-1", "region": "eu-west-1"})
    assert m.status_code == 201, m.text
    assert client.post(f"/api/v1/models/{m.json()['id']}/approve", headers=H(principal="alice"),
                       json={}).status_code == 403
    assert client.post(f"/api/v1/models/{m.json()['id']}/approve", headers=H(principal="bob"),
                       json={}).status_code == 200
    assert client.get("/api/v1/models", headers=H("tenant-b")).json()["items"] == []

    # SCIM: tenant-scoped below the application
    p = H(role="identity_provisioner")
    u = client.post("/scim/v2/Users", headers=p, json={"userName": "carol"})
    assert u.status_code == 201, u.text
    assert client.get(f"/scim/v2/Users/{u.json()['id']}",
                      headers=H("tenant-b", role="identity_provisioner")).status_code == 404
    engine = create_engine(_app_url())
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM scim_users")).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM model_inventory")).scalar() == 0

    # approval delegation
    d = client.post("/api/v1/approvals/delegations", headers=H(role="approver"),
                    json={"delegate": "dave", "expires_in_hours": 4, "reason": "leave"})
    assert d.status_code == 201, d.text

    # shared failed-login throttle writes to the database
    for _ in range(3):
        assert client.get("/api/v1/agents",
                          headers={"Authorization": "Bearer acp_nope_nope"}).status_code == 401
    with engine.connect() as conn:
        assert conn.execute(text("SELECT coalesce(sum(count), 0) FROM auth_failures")).scalar() >= 3
    engine.dispose()

    # residency: pinned elsewhere, this deployment refuses the tenant
    assert client.put("/api/v1/tenant/region", headers=boot,
                      json={"region": "us-east-1"}).status_code == 200
    assert client.get("/api/v1/models", headers=H(principal="alice")).status_code == 421
    assert client.get("/api/v1/models", headers=H("tenant-b")).status_code == 200
    assert client.get("/api/v1/audit/verify", headers=boot).json()["ok"] is True


def test_upgrade_from_01_into_migrated_postgres(pg, tmp_path):
    import base64
    import sqlite3

    from acp.cli import admin
    from acp.core.config import Settings

    old = tmp_path / "old.db"
    con = sqlite3.connect(old)
    con.executescript((ROOT / "tests/fixtures/acp-0.1.sql").read_text())
    con.commit()
    con.close()
    cfg = Settings(database_url=OWNER_URL, api_key=API_KEY, auto_migrate=False,
                   ledger_signing_key_b64=base64.b64encode(b"n" * 32).decode(),
                   data_encryption_key_b64=base64.b64encode(b"d" * 32).decode())
    out = admin.upgrade_from_01(source_url=f"sqlite:///{old}", archive_dir=str(tmp_path / "a"),
                                settings=cfg,
                                legacy_seed_b64=base64.b64encode(bytes(range(32))).decode())
    assert out["copied"]["tasks"] == 4 and len(out["tenants"]) == 3
    from acp.core.container import build_container

    container = build_container(cfg, component="worker")
    with container.session() as s:
        for tenant in out["tenants"]:
            assert container.audit_ledger.verify(s, tenant)["ok"] is True
