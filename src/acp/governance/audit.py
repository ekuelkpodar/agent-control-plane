"""Append-only, hash-chained, Ed25519-signed audit ledger.

Integrity model
---------------
* Each tenant has its own chain. An entry's hash covers the previous entry's
  hash and its own canonical body, including a gapless ``tenant_seq``.
* ``audit_chain_heads`` holds one signed row per tenant (entry count + head
  hash). Every append locks that row, which serializes writers, and
  ``verify`` compares the chain with it, which detects truncation.
* Checkpoints (the signed head) are published to sinks the service cannot
  rewrite. ``verify`` checks the chain against every checkpoint it is given,
  which detects a rollback of both the ledger and its head.
* The database rejects UPDATE/DELETE on the ledger (``acp.db.guards``).
* Every entry names the key that signed it, so keys can be rotated.

Evidence model
--------------
The ledger stores a digest of the (redacted) inputs. The redacted inputs
themselves go to ``audit_payloads``, encrypted under a per-tenant data key,
so an examiner can read what happened and a tenant's evidence can be erased
without breaking the chain.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Iterable
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from acp.core.crypto import Ed25519Signer, EnvelopeCipher, KeyRing, Signer
from acp.core.utils import canonical_json, digest, new_id, redact, sha256_hex, utcnow
from acp.db.models import (
    AuditChainHead,
    AuditCheckpoint,
    AuditEntry,
    AuditPayload,
    TenantDataKey,
)

log = logging.getLogger(__name__)
GENESIS = "GENESIS" + "0" * 57  # 64-char genesis prev_hash
HASH_VERSION = 2


def head_message(tenant_id: str, entry_count: int, head_hash: str) -> bytes:
    return f"acp-audit-head|{tenant_id}|{entry_count}|{head_hash}".encode()


def entry_to_dict(e: AuditEntry) -> dict[str, Any]:
    return {
        "seq": e.seq, "tenant_id": e.tenant_id, "tenant_seq": e.tenant_seq,
        "task_id": e.task_id, "timestamp": e.timestamp.isoformat(),
        "event_type": e.event_type, "actor": e.actor, "action": e.action,
        "inputs_digest": e.inputs_digest, "policy": e.policy, "risk": e.risk,
        "delegation_chain": e.delegation_chain, "result": e.result,
        "context": e.context, "prev_hash": e.prev_hash, "entry_hash": e.entry_hash,
        "signature": e.signature, "key_id": e.key_id,
    }


def _body(d: dict[str, Any]) -> dict[str, Any]:
    return {
        "v": HASH_VERSION,
        "tenant_id": d["tenant_id"], "tenant_seq": d["tenant_seq"], "task_id": d["task_id"],
        "timestamp": d["timestamp"], "event_type": d["event_type"], "actor": d["actor"],
        "action": d["action"], "inputs_digest": d["inputs_digest"], "policy": d["policy"],
        "risk": d["risk"], "delegation_chain": d["delegation_chain"], "result": d["result"],
        "context": d["context"], "key_id": d["key_id"],
    }


def _break(checked: int, entry: dict | None, reason: str, tenant_id: str | None = None) -> dict:
    return {"ok": False, "checked": checked, "first_break": {
        "seq": entry.get("seq") if entry else None,
        "tenant_id": entry.get("tenant_id") if entry else tenant_id,
        "reason": reason}}


def verify_chain(
    entries: Iterable[dict[str, Any]],
    keyring: KeyRing,
    heads: dict[str, dict[str, Any]] | None = None,
    checkpoints: Iterable[dict[str, Any]] = (),
    tsa=None,
    require_timestamps: bool = False,
) -> dict[str, Any]:
    """Pure verification over exported entries (oldest first). Used by the
    service and by the offline ``acp-audit-verify`` tool.

    heads: {tenant_id: {entry_count, head_hash, signature, key_id}}; when given,
    every tenant in it must end exactly at its head.
    checkpoints: [{tenant_id, entry_count, head_hash, signature, key_id[, tsa_token]}].
    tsa: a ``TimestampAuthority``; when given, every checkpoint carrying an
    RFC 3161 token has it verified. ``require_timestamps`` additionally fails
    checkpoints that carry none.
    """
    checked = 0
    last: dict[str, dict[str, Any]] = {}
    at_seq: dict[tuple[str, int], str] = {}
    for e in entries:
        t = e["tenant_id"]
        prev = last.get(t)
        if e["tenant_seq"] != (prev["tenant_seq"] + 1 if prev else 1):
            return _break(checked, e, "gap: tenant_seq is not contiguous (entries missing)")
        if e["prev_hash"] != (prev["entry_hash"] if prev else GENESIS):
            return _break(checked, e, "link-broken: prev_hash does not match previous entry_hash")
        if sha256_hex(e["prev_hash"] + "|" + canonical_json(_body(e))) != e["entry_hash"]:
            return _break(checked, e, "content-altered: entry body hash does not match")
        if not keyring.verify(e["key_id"], e["entry_hash"].encode(), e["signature"]):
            return _break(checked, e, "signature-invalid (or signing key unknown)")
        last[t] = e
        at_seq[(t, e["tenant_seq"])] = e["entry_hash"]
        checked += 1

    for t, head in (heads or {}).items():
        tail = last.get(t)
        count = tail["tenant_seq"] if tail else 0
        tail_hash = tail["entry_hash"] if tail else GENESIS
        if not keyring.verify(head["key_id"],
                              head_message(t, head["entry_count"], head["head_hash"]),
                              head["signature"]):
            return _break(checked, tail, "chain-head signature invalid", t)
        if head["entry_count"] != count or head["head_hash"] != tail_hash:
            return _break(
                checked, tail,
                f"truncated: chain head records {head['entry_count']} entries, "
                f"ledger holds {count}", t)
    for t in last:
        if heads is not None and t not in heads:
            return _break(checked, last[t], "chain head missing for tenant", t)

    timestamped = 0
    latest_trusted_time: dict[str, str] = {}
    for cp in checkpoints:
        t = cp["tenant_id"]
        if not keyring.verify(cp["key_id"],
                              head_message(t, cp["entry_count"], cp["head_hash"]),
                              cp["signature"]):
            return _break(checked, None, "checkpoint signature invalid", t)
        token = cp.get("tsa_token")
        if token and tsa is not None:
            from acp.governance.timestamp import TimestampError

            try:
                info = tsa.verify(token, checkpoint_message(cp), cp.get("tsa_ocsp"))
            except TimestampError as exc:
                return _break(checked, None, f"checkpoint time-stamp invalid: {exc}", t)
            timestamped += 1
            latest_trusted_time[t] = max(latest_trusted_time.get(t, ""), info["gen_time"])
        elif require_timestamps:
            return _break(checked, None, "checkpoint carries no verifiable trusted time-stamp", t)
        if cp["entry_count"] == 0:
            continue
        if at_seq.get((t, cp["entry_count"])) != cp["head_hash"]:
            return _break(
                checked, None,
                f"checkpoint mismatch: entry {cp['entry_count']} is missing or differs "
                f"from the published checkpoint (ledger rewritten or rolled back)", t)
    return {"ok": True, "checked": checked, "first_break": None,
            "timestamped_checkpoints": timestamped, "latest_trusted_time": latest_trusted_time}


def checkpoint_message(cp: dict[str, Any]) -> bytes:
    """What a TSA time-stamps: the checkpoint's signed head and its signature,
    so the token vouches for this exact signed statement."""
    return (head_message(cp["tenant_id"], cp["entry_count"], cp["head_hash"])
            + b"|" + cp["signature"].encode())


class AuditLedger:
    def __init__(self, signer: Signer | None = None, keyring: KeyRing | None = None,
                 cipher: EnvelopeCipher | None = None, tsa=None):
        self.tsa = tsa  # TimestampAuthority | None
        self._signer = signer or Ed25519Signer(None, purpose="Audit ledger")
        retired = list((keyring.public_keys().values()) if keyring else [])
        self.keyring = KeyRing([*self._signer.verify_keys_b64(), *retired])
        self._cipher = cipher

    @property
    def key_id(self) -> str:
        return self._signer.key_id

    @property
    def algorithm(self) -> str:
        return getattr(self._signer, "algorithm", "Ed25519")

    # ------------------------------------------------------------ append

    def _lock_head(self, session: Session, tenant_id: str) -> AuditChainHead:
        q = select(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id).with_for_update()
        head = session.execute(q).scalars().first()
        if head is not None:
            return head
        try:
            with session.begin_nested():
                session.add(AuditChainHead(
                    tenant_id=tenant_id, entry_count=0, head_hash=GENESIS,
                    key_id=self._signer.key_id,
                    signature=self._signer.sign(head_message(tenant_id, 0, GENESIS))))
        except IntegrityError:
            pass  # another writer created it first; lock theirs
        return session.execute(q.execution_options(populate_existing=True)).scalars().one()

    def append(
        self,
        session: Session,
        *,
        tenant_id: str,
        task_id: str | None = None,
        event_type: str,
        actor: dict[str, Any],
        action: str,
        inputs: Any = None,
        policy: dict[str, Any] | None = None,
        risk: dict[str, Any] | None = None,
        delegation_chain: list | None = None,
        result: str = "",
        context: dict[str, Any] | None = None,
        sensitive_keys: set[str] | frozenset[str] = frozenset(),
        flush: bool = True,  # kept for call compatibility; entries are always flushed
    ) -> AuditEntry:
        """Append one entry. Inputs are redacted BEFORE hashing/writing."""
        redacted_inputs = redact(inputs if inputs is not None else {}, sensitive_keys)
        head = self._lock_head(session, tenant_id)
        ts = utcnow()
        fields = {
            "tenant_id": tenant_id,
            "tenant_seq": head.entry_count + 1,
            "task_id": task_id,
            "timestamp": ts.isoformat(),
            "event_type": event_type,
            "actor": actor,
            "action": action,
            "inputs_digest": digest(redacted_inputs),
            "policy": policy or {},
            "risk": risk or {},
            "delegation_chain": delegation_chain or [],
            "result": result,
            "context": context or {},
            "key_id": self._signer.key_id,
        }
        prev_hash = head.head_hash
        entry_hash = sha256_hex(prev_hash + "|" + canonical_json(_body(fields)))
        row = AuditEntry(
            **{k: v for k, v in fields.items() if k != "timestamp"},
            timestamp=ts, prev_hash=prev_hash, entry_hash=entry_hash,
            signature=self._signer.sign(entry_hash.encode()),
        )
        session.add(row)
        head.entry_count = fields["tenant_seq"]
        head.head_hash = entry_hash
        head.key_id = self._signer.key_id
        head.signature = self._signer.sign(head_message(tenant_id, head.entry_count, entry_hash))
        head.updated_at = ts
        session.flush()
        if self._cipher is not None and redacted_inputs:
            session.add(AuditPayload(
                seq=row.seq, tenant_id=tenant_id,
                ciphertext=self._cipher.encrypt(
                    self._tenant_key(session, tenant_id),
                    canonical_json(redacted_inputs).encode())))
            session.flush()
        return row

    # ------------------------------------------------------------ evidence

    def _tenant_key(self, session: Session, tenant_id: str, create: bool = True) -> str | None:
        row = session.get(TenantDataKey, tenant_id)
        if row is None and create:
            row = TenantDataKey(tenant_id=tenant_id, wrapped_key=self._cipher.new_wrapped_key())
            session.add(row)
            session.flush()
        return row.wrapped_key if row else None

    def read_payload(self, session: Session, tenant_id: str, seq: int) -> dict[str, Any]:
        """Decrypt the evidence for an entry and confirm it matches the ledger digest."""
        entry = session.execute(
            select(AuditEntry).where(AuditEntry.seq == seq, AuditEntry.tenant_id == tenant_id)
        ).scalars().first()
        if entry is None:
            return {"status": "not_found"}
        payload = session.execute(
            select(AuditPayload).where(AuditPayload.seq == seq, AuditPayload.tenant_id == tenant_id)
        ).scalars().first()
        if payload is None or self._cipher is None:
            return {"status": "absent", "inputs_digest": entry.inputs_digest}
        key = self._tenant_key(session, tenant_id, create=False)
        plain = self._cipher.decrypt(key, payload.ciphertext) if key else None
        if plain is None:
            return {"status": "undecryptable", "inputs_digest": entry.inputs_digest}
        content = json.loads(plain)
        return {"status": "ok", "inputs": content, "inputs_digest": entry.inputs_digest,
                "digest_matches": digest(content) == entry.inputs_digest}

    def erase_payload(self, session: Session, tenant_id: str, seq: int) -> bool:
        payload = session.execute(
            select(AuditPayload).where(AuditPayload.seq == seq, AuditPayload.tenant_id == tenant_id)
        ).scalars().first()
        if payload is None:
            return False
        session.delete(payload)
        session.flush()
        return True

    # ------------------------------------------------------------ checkpoints

    def checkpoint(self, session: Session, tenant_id: str) -> dict[str, Any] | None:
        head = session.get(AuditChainHead, tenant_id)
        if head is None:
            return None
        return {"tenant_id": tenant_id, "entry_count": head.entry_count,
                "head_hash": head.head_hash, "signature": head.signature,
                "key_id": head.key_id, "created_at": utcnow().isoformat()}

    def publish_checkpoint(self, session: Session, tenant_id: str, *,
                           directory: str | None = None,
                           webhook_url: str | None = None) -> dict[str, Any] | None:
        """Write the signed head to external sinks and record that we did.
        No-op when nothing was appended since the last checkpoint."""
        cp = self.checkpoint(session, tenant_id)
        if cp is None:
            return None
        latest = session.execute(
            select(AuditCheckpoint).where(AuditCheckpoint.tenant_id == tenant_id)
            .order_by(AuditCheckpoint.entry_count.desc()).limit(1)).scalars().first()
        if latest is not None and latest.entry_count >= cp["entry_count"]:
            return None
        sinks: list[str] = []
        if self.tsa is not None and self.tsa.url:
            # Trusted time from outside the service. A TSA outage must not
            # stop checkpointing: publish without, and say so loudly.
            try:
                stamp = self.tsa.stamp(checkpoint_message(cp))
                cp.update(tsa_token=stamp["token"], tsa_time=stamp["gen_time"],
                          tsa_url=self.tsa.url)
                if stamp.get("ocsp"):
                    cp["tsa_ocsp"] = stamp["ocsp"]
            except Exception as exc:
                log.error("RFC 3161 time-stamp failed for tenant %s (checkpoint published "
                          "without trusted time): %s", tenant_id, exc)
        line = canonical_json(cp)
        if directory:
            os.makedirs(directory, exist_ok=True)
            path = os.path.join(directory, f"{sha256_hex(tenant_id)[:16]}.jsonl")
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            sinks.append(f"file:{path}")
        if webhook_url:
            try:
                httpx.post(webhook_url, json=cp, timeout=5.0).raise_for_status()
                sinks.append("webhook")
            except Exception as exc:
                log.error("audit checkpoint webhook failed for tenant %s: %s", tenant_id, exc)
        session.add(AuditCheckpoint(
            id=new_id(), tenant_id=tenant_id, entry_count=cp["entry_count"],
            head_hash=cp["head_hash"], signature=cp["signature"], key_id=cp["key_id"],
            sinks=sinks, tsa_token=cp.get("tsa_token"), tsa_url=cp.get("tsa_url"),
            tsa_ocsp=cp.get("tsa_ocsp")))
        session.flush()
        return {**cp, "sinks": sinks}

    @staticmethod
    def read_checkpoint_file(directory: str, tenant_id: str) -> list[dict[str, Any]]:
        path = os.path.join(directory, f"{sha256_hex(tenant_id)[:16]}.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    # ------------------------------------------------------------ verify

    def verify(self, session: Session, tenant_id: str | None = None,
               checkpoint_dir: str | None = None) -> dict[str, Any]:
        """Recompute chains oldest->newest, then check them against the signed
        chain heads and every recorded/external checkpoint."""
        q = select(AuditEntry).order_by(AuditEntry.seq.asc())
        hq = select(AuditChainHead)
        cq = select(AuditCheckpoint)
        if tenant_id:
            q = q.where(AuditEntry.tenant_id == tenant_id)
            hq = hq.where(AuditChainHead.tenant_id == tenant_id)
            cq = cq.where(AuditCheckpoint.tenant_id == tenant_id)
        heads = {h.tenant_id: {"entry_count": h.entry_count, "head_hash": h.head_hash,
                               "signature": h.signature, "key_id": h.key_id}
                 for h in session.execute(hq).scalars()}
        checkpoints = [{"tenant_id": c.tenant_id, "entry_count": c.entry_count,
                        "head_hash": c.head_hash, "signature": c.signature, "key_id": c.key_id,
                        "tsa_token": c.tsa_token, "tsa_ocsp": c.tsa_ocsp}
                       for c in session.execute(cq).scalars()]
        if checkpoint_dir:
            for t in ([tenant_id] if tenant_id else list(heads)):
                checkpoints.extend(self.read_checkpoint_file(checkpoint_dir, t))
        entries = (entry_to_dict(r) for r in session.execute(q).scalars().yield_per(1000))
        out = verify_chain(entries, self.keyring, heads=heads, checkpoints=checkpoints,
                           tsa=self.tsa)
        out["checkpoints_checked"] = len(checkpoints)
        return out
