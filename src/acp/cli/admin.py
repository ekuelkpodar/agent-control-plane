"""Operator commands: ``acp-admin``.

    acp-admin upgrade-from-0.1 --source <0.1 database URL> --archive-dir <dir>
    acp-admin verify-legacy-archive <file> [--verify-key-b64 <key>]
    acp-admin reseal
    acp-admin fips-check

``upgrade-from-0.1`` moves a 0.1 installation into a database already at the
current schema (``alembic upgrade head``), without discarding its history:

1. The 0.1 audit ledger is verified with the 0.1 algorithm (hash chain, and
   signatures when the old signing key is supplied).
2. It is written, per tenant, to an archive file. Nothing in it is altered, so
   it stays verifiable on its own with ``verify-legacy-archive``.
3. Registry and task data is copied. Agents, tools and policy bundles are
   sealed with the current signing key: running the command is the operator
   vouching for the content being imported.
4. Each tenant's new ledger opens with a ``LedgerMigrated`` entry that records
   the old chain's head hash, length, verification result and the archive's
   SHA-256. The old history is thereby anchored in the new, signed chain.

Not carried over: delegation tokens (0.1 tokens were HMAC-signed and are
short-lived) and the event outbox. Approvals still awaiting a decision are
expired, because a 0.1 approval is not bound to the action it approves;
re-running the task raises a new one.

Connect to the target as the table-owning role: the command spans tenants.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from sqlalchemy import MetaData, create_engine, func, select

from acp.core.utils import canonical_json, sha256_hex

LEGACY_GENESIS = "GENESIS" + "0" * 57
# Order matters only for readability; there are no foreign keys between these.
COPIED_TABLES = ("tenants", "tools", "agents", "agent_lifecycle_events", "tasks", "task_steps",
                 "approvals", "budgets", "cost_records", "policy_bundles", "memory_entries",
                 "knowledge_sources", "knowledge_chunks", "evaluations", "learning_proposals",
                 "events")
MIGRATION_PRINCIPAL = "migrated-from-0.1"


# ------------------------------------------------------------ legacy ledger

def legacy_body(entry: dict) -> dict:
    return {k: entry[k] for k in ("tenant_id", "task_id", "timestamp", "event_type", "actor",
                                  "action", "inputs_digest", "policy", "risk",
                                  "delegation_chain", "result")}


def verify_legacy(entries: list[dict], verify_key_b64: str | None = None) -> dict:
    """Verify 0.1 entries (one tenant, oldest first) with the 0.1 algorithm."""
    key = None
    if verify_key_b64:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(verify_key_b64))
    prev = LEGACY_GENESIS
    for n, entry in enumerate(entries):
        where = {"seq": entry.get("seq"), "position": n}
        if entry["prev_hash"] != prev:
            return {"ok": False, "checked": n, "first_break": {**where, "reason": "link broken"}}
        if sha256_hex(prev + "|" + canonical_json(legacy_body(entry))) != entry["entry_hash"]:
            return {"ok": False, "checked": n,
                    "first_break": {**where, "reason": "entry content does not match its hash"}}
        if key is not None:
            try:
                key.verify(base64.b64decode(entry["signature"]), entry["entry_hash"].encode())
            except Exception:
                return {"ok": False, "checked": n,
                        "first_break": {**where, "reason": "signature does not verify"}}
        prev = entry["entry_hash"]
    return {"ok": True, "checked": len(entries), "head_hash": prev,
            "signatures_verified": key is not None}


def _legacy_verify_key(seed_b64: str | None, verify_key_b64: str | None) -> str | None:
    if verify_key_b64:
        return verify_key_b64
    if seed_b64:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        public = Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64)).public_key()
        return base64.b64encode(public.public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw)).decode()
    return None


def _read_legacy_ledger(conn, meta: MetaData) -> dict[str, list[dict]]:
    table = meta.tables.get("audit_entries")
    by_tenant: dict[str, list[dict]] = {}
    if table is None:
        return by_tenant
    for row in conn.execute(select(table).order_by(table.c.seq)).mappings():
        entry = dict(row)
        entry["timestamp"] = entry["timestamp"].isoformat()
        by_tenant.setdefault(entry["tenant_id"], []).append(entry)
    return by_tenant


def _read_archive(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _safe_name(tenant_id: str) -> str:
    kept = "".join(c if c.isalnum() or c in "-_." else "_" for c in tenant_id)[:80]
    return f"{kept}-{hashlib.sha256(tenant_id.encode()).hexdigest()[:8]}"


# ------------------------------------------------------------------ upgrade

def upgrade_from_01(*, source_url: str, archive_dir: str, settings=None,
                    legacy_seed_b64: str | None = None, legacy_verify_key_b64: str | None = None,
                    accept_broken_ledger: bool = False, operator: str = "operator") -> dict:
    from acp.core.config import settings as default_settings
    from acp.core.container import build_container
    from acp.db.models import Agent, Approval, AuditEntry, Base, Task, Tool
    from acp.governance import policy_store

    settings = settings or default_settings
    verify_key = _legacy_verify_key(legacy_seed_b64, legacy_verify_key_b64)
    source = create_engine(source_url)
    meta = MetaData()
    meta.reflect(bind=source)
    if "audit_entries" in meta.tables and "tenant_seq" in meta.tables["audit_entries"].c:
        raise SystemExit("the source database is not a 0.1 schema (it has a 0.2+ audit ledger)")

    with source.connect() as src:
        ledgers = _read_legacy_ledger(src, meta)
        checks = {t: verify_legacy(entries, verify_key) for t, entries in ledgers.items()}
        broken = {t: c for t, c in checks.items() if not c["ok"]}
        if broken and not accept_broken_ledger:
            raise SystemExit(
                "the 0.1 audit ledger does not verify; nothing was changed.\n"
                + json.dumps(broken, indent=2, default=str)
                + "\nInvestigate first. --accept-broken-ledger imports anyway and records "
                  "the failure in the new ledger.")

        container = build_container(settings, component="worker")
        with container.session() as session:
            for model in (Agent, Tool, Task, AuditEntry):
                if session.execute(select(func.count()).select_from(model)).scalar():
                    raise SystemExit(f"the target database is not empty ({model.__tablename__} "
                                     "has rows); upgrade into a freshly migrated database")

            # 1. archive the old ledger, per tenant, unaltered
            out_dir = Path(archive_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            archives = {}
            for tenant_id, entries in ledgers.items():
                path = out_dir / f"legacy-ledger-0.1-{_safe_name(tenant_id)}.jsonl"
                data = "".join(json.dumps(e, sort_keys=True, default=str) + "\n" for e in entries)
                path.write_text(data, encoding="utf-8")
                archives[tenant_id] = {"file": str(path),
                                       "sha256": hashlib.sha256(data.encode()).hexdigest()}

            # 2. copy data over the columns both schemas share
            copied = {}
            for name in COPIED_TABLES:
                old, new = meta.tables.get(name), Base.metadata.tables[name]
                if old is None:
                    continue
                shared = [c for c in new.c if c.name in old.c]
                rows = [dict(r) for r in src.execute(select(*shared)).mappings()]
                for row in rows:
                    if "created_by" in new.c and "created_by" not in old.c:
                        row["created_by"] = MIGRATION_PRINCIPAL
                if rows:
                    session.execute(new.insert(), rows)
                copied[name] = len(rows)
            session.flush()

            # 3. approvals that were never decided cannot be honoured
            pending = session.execute(select(Approval).where(
                Approval.status == "requested")).scalars().all()
            for approval in pending:
                approval.status = "expired"

            # 4. seal the imported registry and policies with the current key
            agents = session.execute(select(Agent)).scalars().all()
            tools = session.execute(select(Tool)).scalars().all()
            for row in agents:
                container.sealer.seal_agent(row)
            for row in tools:
                container.sealer.seal_tool(row)
            policies = policy_store.reseal_all(session, container.sealer)

            # 5. anchor the old chain in the new one
            tenants = set(ledgers)
            for name in ("agents", "tools", "tasks"):
                table = Base.metadata.tables[name]
                tenants |= set(session.execute(select(table.c.tenant_id).distinct()).scalars())
            for tenant_id in sorted(tenants):
                entries = ledgers.get(tenant_id, [])
                check = checks.get(tenant_id, {"ok": True, "checked": 0,
                                               "head_hash": LEGACY_GENESIS,
                                               "signatures_verified": False})
                container.audit_ledger.append(
                    session, tenant_id=tenant_id, event_type="LedgerMigrated",
                    actor={"type": "operator", "principal": operator}, action="ledger.migrate",
                    inputs={
                        "from_version": "0.1",
                        "legacy_entries": len(entries),
                        "legacy_head_hash": entries[-1]["entry_hash"] if entries
                        else LEGACY_GENESIS,
                        "legacy_first_timestamp": entries[0]["timestamp"] if entries else None,
                        "legacy_last_timestamp": entries[-1]["timestamp"] if entries else None,
                        "legacy_chain_verified": bool(check["ok"]),
                        "legacy_signatures_verified": bool(check.get("signatures_verified"))
                        and bool(check["ok"]),
                        "legacy_first_break": check.get("first_break"),
                        "archive_sha256": archives.get(tenant_id, {}).get("sha256"),
                        "archive_file": Path(archives[tenant_id]["file"]).name
                        if tenant_id in archives else None,
                    },
                    result="migrated" if check["ok"] else "migrated_unverified")
            session.commit()
    return {"ok": True, "tenants": sorted(tenants), "copied": copied,
            "legacy_ledger": {t: {k: v for k, v in c.items() if k != "head_hash"} | {
                "head_hash": c.get("head_hash")} for t, c in checks.items()},
            "archives": archives, "pending_approvals_expired": len(pending),
            "sealed": {"agents": len(agents), "tools": len(tools), "policy_bundles": policies}}


def reseal(settings=None) -> dict:
    """Seal policy bundles that carry no seal. Vouches for what is stored."""
    from acp.core.config import settings as default_settings
    from acp.core.container import build_container
    from acp.governance import policy_store

    container = build_container(settings or default_settings, component="worker")
    with container.session() as session:
        count = policy_store.reseal_all(session, container.sealer)
        session.commit()
    return {"ok": True, "policy_bundles_sealed": count}


def fips_check() -> dict:
    """Report whether the cryptographic library runs a FIPS provider and
    exercise the primitives the service uses."""
    import os

    from cryptography.hazmat.backends.openssl import backend

    from acp.core import crypto

    out: dict = {"openssl": backend.openssl_version_text(),
                 "fips_provider_active": crypto.fips_enabled(), "primitives": {}}

    def attempt(name: str, fn) -> None:
        try:
            fn()
            out["primitives"][name] = "ok"
        except Exception as exc:
            out["primitives"][name] = f"unavailable ({type(exc).__name__})"

    def p256():
        signer = crypto.EcdsaP256Signer(None, purpose="fips-check")
        assert crypto.KeyRing(signer.verify_keys_b64()).verify(
            signer.key_id, b"m", signer.sign(b"m"))

    def ed25519():
        signer = crypto.Ed25519Signer(None, purpose="fips-check")
        assert crypto.KeyRing(signer.verify_keys_b64()).verify(
            signer.key_id, b"m", signer.sign(b"m"))

    def aes_gcm():
        cipher = crypto.EnvelopeCipher(base64.b64encode(os.urandom(32)).decode(),
                                       allow_legacy=False)
        wrapped = cipher.new_wrapped_key()
        assert cipher.decrypt(wrapped, cipher.encrypt(wrapped, b"m")) == b"m"

    attempt("ecdsa-p256-sha256", p256)
    attempt("aes-256-gcm", aes_gcm)
    attempt("sha-256", lambda: hashlib.sha256(b"m").hexdigest())
    attempt("ed25519", ed25519)
    try:
        import nacl  # noqa: F401

        out["libsodium_present"] = True
    except ImportError:
        out["libsodium_present"] = False
    required = ("ecdsa-p256-sha256", "aes-256-gcm", "sha-256")
    out["ok"] = (out["fips_provider_active"] and not out["libsodium_present"]
                 and all(out["primitives"][p] == "ok" for p in required))
    out["recommended_signature_algorithm"] = (
        "ed25519 or ecdsa-p256" if out["primitives"]["ed25519"] == "ok" else "ecdsa-p256")
    return out


# ---------------------------------------------------------------------- cli

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="acp-admin", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    up = sub.add_parser("upgrade-from-0.1", help="import a 0.1 database")
    up.add_argument("--source", required=True, help="SQLAlchemy URL of the 0.1 database")
    up.add_argument("--target", help="URL of the migrated database (default: ACP_DATABASE_URL)")
    up.add_argument("--archive-dir", required=True, help="where to write the 0.1 ledger archive")
    up.add_argument("--legacy-signing-seed-b64",
                    help="the 0.1 ACP_LEDGER_SIGNING_KEY_B64, to verify old signatures "
                         "(prefer the ACP_LEGACY_LEDGER_SEED_B64 environment variable)")
    up.add_argument("--legacy-verify-key-b64", help="the 0.1 ledger public key instead")
    up.add_argument("--accept-broken-ledger", action="store_true")
    up.add_argument("--operator", default="operator", help="who is running the upgrade")

    ver = sub.add_parser("verify-legacy-archive", help="re-verify an archived 0.1 ledger")
    ver.add_argument("file")
    ver.add_argument("--verify-key-b64")

    sub.add_parser("reseal", help="seal unsealed policy bundles with the current key")
    sub.add_parser("fips-check", help="check the FIPS provider and the primitives in use")
    args = parser.parse_args(argv)

    if args.command == "fips-check":
        result = fips_check()
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    if args.command == "verify-legacy-archive":
        data = Path(args.file).read_bytes()
        result = verify_legacy(_read_archive(args.file), args.verify_key_b64)
        result["archive_sha256"] = hashlib.sha256(data).hexdigest()
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    if args.command == "reseal":
        print(json.dumps(reseal(), indent=2))
        return 0
    import os

    from acp.core.config import settings

    cfg = settings.model_copy(update={"database_url": args.target}) if args.target else settings
    result = upgrade_from_01(
        source_url=args.source, archive_dir=args.archive_dir, settings=cfg,
        legacy_seed_b64=args.legacy_signing_seed_b64 or os.environ.get(
            "ACP_LEGACY_LEDGER_SEED_B64"),
        legacy_verify_key_b64=args.legacy_verify_key_b64,
        accept_broken_ledger=args.accept_broken_ledger, operator=args.operator)
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
