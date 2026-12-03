"""Upgrade from a database written by the 0.1 release.

``tests/fixtures/acp-0.1.sql`` is a dump of a database produced by running the
0.1 code itself (three tenants, completed tasks, one decided and one pending
approval), with the ledger signed by the seed below.
"""

import base64
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from acp.cli import admin
from tests.conftest import API_KEY, bootstrap_headers, mk_task

FIXTURE = Path(__file__).parent.parent / "fixtures" / "acp-0.1.sql"
LEGACY_SEED = base64.b64encode(bytes(range(32))).decode()


@pytest.fixture()
def legacy_db(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(FIXTURE.read_text())
    con.commit()
    con.close()
    return path


def _settings(tmp_path):
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    reset_db_cache()
    return Settings(database_url=f"sqlite:///{tmp_path / 'new.db'}", api_key=API_KEY,
                    ledger_signing_key_b64=base64.b64encode(b"n" * 32).decode(),
                    data_encryption_key_b64=base64.b64encode(b"d" * 32).decode())


def test_upgrade_keeps_history_and_produces_a_working_system(tmp_path, legacy_db):
    from acp.api.app import create_app

    cfg = _settings(tmp_path)
    out = admin.upgrade_from_01(source_url=f"sqlite:///{legacy_db}",
                                archive_dir=str(tmp_path / "archive"), settings=cfg,
                                legacy_seed_b64=LEGACY_SEED, operator="ops@example.test")
    assert out["tenants"] == ["tenant-a", "tenant-b", "tenant-c"]
    assert out["copied"]["agents"] == 3 and out["copied"]["tools"] == 7
    assert out["copied"]["tasks"] == 4 and out["pending_approvals_expired"] == 1
    assert all(c["ok"] and c["signatures_verified"] for c in out["legacy_ledger"].values())
    assert sum(c["checked"] for c in out["legacy_ledger"].values()) == 55

    client = TestClient(create_app(cfg), raise_server_exceptions=False)
    h = bootstrap_headers("tenant-a")
    # the new chain verifies and opens with the anchor to the old one
    assert client.get("/api/v1/audit/verify", headers=h).json()["ok"] is True
    first = client.get("/api/v1/audit?event_type=LedgerMigrated", headers=h).json()["items"]
    assert len(first) == 1 and first[0]["result"] == "migrated"

    # the archive verifies on its own and matches what the anchor recorded
    archive = out["archives"]["tenant-a"]
    assert admin.main(["verify-legacy-archive", archive["file"]]) == 0
    entries = admin._read_archive(archive["file"])
    check = admin.verify_legacy(entries, admin._legacy_verify_key(LEGACY_SEED, None))
    assert check["ok"] and check["head_hash"] == out["legacy_ledger"]["tenant-a"]["head_hash"]

    # imported agents and tools are sealed and usable: a new task runs end to end
    agents = client.get("/api/v1/agents", headers=h).json()
    assert len(agents["items"] if isinstance(agents, dict) else agents) == 1
    task = mk_task(client, h, "book a shipment from NYC to Boston",
                   {"args": {"origin": "NYC", "dest": "Boston"}})
    r = client.post(f"/api/v1/tasks/{task['id']}/execute", headers=h)
    assert r.json()["status"] == "completed", r.text
    assert client.get("/api/v1/audit/verify", headers=h).json()["ok"] is True

    # the approval that was pending in 0.1 is not honoured
    pending = client.get("/api/v1/approvals?status=requested",
                         headers=bootstrap_headers("tenant-c")).json()["items"]
    assert pending == []
    # a second run refuses a non-empty target
    with pytest.raises(SystemExit, match="not empty"):
        admin.upgrade_from_01(source_url=f"sqlite:///{legacy_db}",
                              archive_dir=str(tmp_path / "archive2"), settings=cfg)
    client.close()


def test_upgrade_refuses_a_tampered_legacy_ledger(tmp_path, legacy_db):
    con = sqlite3.connect(legacy_db)
    con.execute("update audit_entries set result='allow' where seq=("
                "select min(seq) from audit_entries where tenant_id='tenant-b' "
                "and result!='allow')")
    con.commit()
    con.close()
    cfg = _settings(tmp_path)
    with pytest.raises(SystemExit, match="does not verify"):
        admin.upgrade_from_01(source_url=f"sqlite:///{legacy_db}",
                              archive_dir=str(tmp_path / "a"), settings=cfg)
    assert not (tmp_path / "a").exists()

    out = admin.upgrade_from_01(source_url=f"sqlite:///{legacy_db}",
                                archive_dir=str(tmp_path / "a"), settings=cfg,
                                accept_broken_ledger=True)
    assert out["legacy_ledger"]["tenant-b"]["ok"] is False
    assert out["legacy_ledger"]["tenant-a"]["ok"] is True
    from acp.core.container import build_container
    from acp.db.models import AuditEntry

    with build_container(cfg, component="worker").session() as s:
        rows = {e.tenant_id: e for e in s.query(AuditEntry).filter_by(event_type="LedgerMigrated")}
    assert rows["tenant-b"].result == "migrated_unverified"
    assert rows["tenant-a"].result == "migrated"


def test_wrong_legacy_key_fails_signature_verification(legacy_db):
    con = sqlite3.connect(legacy_db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute(
        "select * from audit_entries where tenant_id='tenant-a' order by seq")]
    for r in rows:
        r["timestamp"] = r["timestamp"].replace(" ", "T")
        for k in ("actor", "policy", "risk", "delegation_chain"):
            r[k] = json.loads(r[k])
    assert admin.verify_legacy(rows, admin._legacy_verify_key(LEGACY_SEED, None))["ok"]
    wrong = admin._legacy_verify_key(base64.b64encode(b"w" * 32).decode(), None)
    assert admin.verify_legacy(rows, wrong)["first_break"]["reason"] == "signature does not verify"
