"""Offline audit verification: ``acp-audit-verify``.

Verifies an exported ledger without access to the service or its database.

    acp-audit-verify export.jsonl --keys keys.json [--checkpoints cp.jsonl ...]

* ``export.jsonl``: the body of ``GET /api/v1/audit/export``.
* ``keys.json``: the body of ``GET /api/v1/audit/keys`` (obtain it through a
  channel you trust; it is what anchors the signatures).
* ``--checkpoints``: checkpoint files written to external storage. Supplying
  them detects truncation or rollback that also replaced the exported head.

Exit status 0 when the chain verifies, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys

from acp.core.crypto import KeyRing
from acp.governance.audit import verify_chain


def _read_jsonl(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def run(export_path: str, keys_path: str, checkpoint_paths: list[str],
        tsa_certs: str | None = None, require_timestamps: bool = False,
        tsa_crl: str | None = None, require_tsa_ocsp: bool = False) -> dict:
    with open(keys_path, encoding="utf-8") as fh:
        keys = json.load(fh)
    keyring = KeyRing(list((keys.get("keys") or keys).values()))
    entries, heads = [], {}
    for rec in _read_jsonl(export_path):
        kind = rec.pop("type", "entry")
        if kind == "head":
            if rec.get("tenant_id"):
                heads[rec["tenant_id"]] = rec
        else:
            entries.append(rec)
    entries.sort(key=lambda e: e["seq"])
    checkpoints = [cp for p in checkpoint_paths for cp in _read_jsonl(p)]
    tenants = {e["tenant_id"] for e in entries} | set(heads)
    checkpoints = [cp for cp in checkpoints if cp.get("tenant_id") in tenants]
    tsa = None
    if tsa_certs:
        from acp.governance.timestamp import TimestampAuthority

        crl_data = None
        if tsa_crl:
            with open(tsa_crl, "rb") as fh:
                crl_data = fh.read()
        with open(tsa_certs, "rb") as fh:
            tsa = TimestampAuthority(None, fh.read(), crl_data=crl_data)
        tsa.require_ocsp = require_tsa_ocsp
    out = verify_chain(entries, keyring, heads=heads or None, checkpoints=checkpoints,
                       tsa=tsa, require_timestamps=require_timestamps)
    out["head_checked"] = bool(heads)
    out["checkpoints_checked"] = len(checkpoints)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="acp-audit-verify", description=__doc__.split("\n\n")[0])
    ap.add_argument("export")
    ap.add_argument("--keys", required=True)
    ap.add_argument("--checkpoints", nargs="*", default=[])
    ap.add_argument("--tsa-certs", help="PEM bundle of trusted time-stamping certificates; "
                    "verifies the RFC 3161 token on each checkpoint")
    ap.add_argument("--require-tsa-ocsp", action="store_true",
                    help="fail a time-stamped checkpoint that carries no stored OCSP response "
                         "for the time-stamping certificate")
    ap.add_argument("--tsa-crl", help="CRL(s) for the time-stamping certificate's issuer "
                    "(PEM or DER); a token signed by a revoked certificate fails")
    ap.add_argument("--require-timestamps", action="store_true",
                    help="fail if a checkpoint has no verifiable trusted time-stamp")
    args = ap.parse_args(argv)
    result = run(args.export, args.keys, args.checkpoints, args.tsa_certs,
                 args.require_timestamps, args.tsa_crl, args.require_tsa_ocsp)
    print(json.dumps(result, indent=2))
    if result["ok"] and not result["head_checked"] and not result["checkpoints_checked"]:
        print("warning: no chain head or checkpoint supplied; truncation cannot be ruled out",
              file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
