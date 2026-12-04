#!/usr/bin/env python3
"""Installation and operational qualification of a running control plane.

    scripts/validation_kit.py https://acp.example.internal <platform-admin-key> \\
        [--ca ca.pem] [--out validation-report] [--image-digest sha256:...]

Runs a fixed protocol against the deployment and writes two files:

    <out>.json   every test with its requirement, expected and observed result
    <out>.md     the same as a protocol record with signature lines

IQ (installation qualification) records what is installed and how it is
configured. OQ (operational qualification) exercises the controls from the
outside, the way a user or an attacker would, in two throwaway tenants.
PQ (performance qualification: your agents, your tools, your procedures) is
yours to define; docs/compliance/validation.md has a template.

Standard library only. Exit status 0 only if every test passes.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import ssl
import sys
import urllib.error
import urllib.request
import uuid

PROTOCOL_VERSION = "1"


class Target:
    def __init__(self, base: str, ca_file: str | None):
        self.base = base.rstrip("/")
        self.context = (ssl.create_default_context(cafile=ca_file)
                        if self.base.startswith("https") else None)

    def call(self, method: str, path: str, key: str | None = None, body: dict | None = None,
             headers: dict | None = None) -> tuple[int, dict]:
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        if key:
            hdrs["Authorization"] = f"Bearer {key}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30, context=self.context) as resp:  # noqa: S310
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = {"raw": raw.decode(errors="replace")[:500]}
            return exc.code, parsed if isinstance(parsed, dict) else {"body": parsed}


class Protocol:
    def __init__(self):
        self.results: list[dict] = []

    def record(self, test_id: str, requirement: str, expected: str, observed: object,
               passed: bool) -> bool:
        self.results.append({"id": test_id, "requirement": requirement, "expected": expected,
                             "observed": str(observed)[:400], "result": "pass" if passed else "FAIL"})
        print(f"{'pass' if passed else 'FAIL'}  {test_id}  {requirement}")
        return passed


def installation(t: Target, p: Protocol, admin: str, image_digest: str) -> dict:
    facts: dict = {"image_digest": image_digest or "not supplied"}
    status, health = t.call("GET", "/health")
    facts["version"] = health.get("version")
    p.record("IQ-01", "The service answers and reports its version",
             "HTTP 200 with a version", f"{status} {health}", status == 200 and bool(health.get("version")))

    status, posture = t.call("GET", "/api/v1/admin/posture", admin, headers={"X-Tenant-ID": "iq"})
    facts["posture"] = posture if status == 200 else {}
    p.record("IQ-02", "The effective security configuration can be read by a platform administrator",
             "HTTP 200", status, status == 200)
    findings = posture.get("findings") or []
    p.record("IQ-03", "No insecure or development setting is in effect",
             "no findings", findings or "none", status == 200 and not findings)
    p.record("IQ-04", "The service runs in the production profile",
             "environment = production", posture.get("environment"),
             posture.get("environment") == "production")
    p.record("IQ-05", "Policy decisions come from the external policy engine (OPA)",
             "OPAEngine", posture.get("policy_engine"), posture.get("policy_engine") == "OPAEngine")
    p.record("IQ-06", "Data is stored in PostgreSQL",
             "postgresql", posture.get("database"),
             str(posture.get("database", "")).startswith("postgresql"))
    p.record("IQ-07", "Tool credentials are brokered from Vault, not from the environment",
             "VaultSecretBroker", posture.get("secret_broker"),
             posture.get("secret_broker") == "VaultSecretBroker")

    status, keys = t.call("GET", "/api/v1/audit/keys", admin, headers={"X-Tenant-ID": "iq"})
    facts["ledger_keys"] = keys if status == 200 else {}
    p.record("IQ-08", "The audit ledger's public verification keys are published",
             "HTTP 200 with at least one key", status,
             status == 200 and bool(keys))
    return facts


def operation(t: Target, p: Protocol, admin: str) -> None:
    run = uuid.uuid4().hex[:8]
    ta, tb = f"oq-a-{run}", f"oq-b-{run}"

    def mint(tenant: str, who: str, role: str) -> str:
        status, body = t.call("POST", "/api/v1/api-keys", admin,
                              {"principal": f"{who}@{tenant}", "role": role},
                              headers={"X-Tenant-ID": tenant})
        if status != 201:
            raise SystemExit(f"cannot mint a credential for {who} ({status} {body}); "
                             "is the key a platform administrator's?")
        return body["api_key"]

    alice, bob = mint(ta, "alice", "tenant_admin"), mint(ta, "bob", "tenant_admin")
    vera, mallory = mint(ta, "vera", "viewer"), mint(tb, "mallory", "tenant_admin")

    # ---- identification and authentication
    status, _ = t.call("GET", "/api/v1/agents")
    p.record("OQ-01", "A request without a credential is refused", "401", status, status == 401)
    status, _ = t.call("GET", "/api/v1/agents", "acp_not-a-real-key")
    p.record("OQ-02", "A request with an unknown credential is refused", "401", status, status == 401)
    status, who = t.call("GET", "/api/v1/whoami", vera,
                         headers={"X-Role": "platform_admin", "X-Principal": "root",
                                  "X-Tenant-ID": tb})
    p.record("OQ-03", "Identity, role and tenant come from the credential, not from request headers",
             f"viewer in {ta}", who,
             status == 200 and who.get("role") == "viewer" and who.get("tenant_id") == ta)

    # ---- authorisation
    tool_body = {"name": "mock_get_quote", "description": "OQ", "risk_class": "low",
                 "cost_per_call": 0.01}
    status, body = t.call("POST", "/api/v1/tools", vera, tool_body)
    p.record("OQ-04", "A viewer cannot register a tool", "403", status, status == 403)
    status, quote = t.call("POST", "/api/v1/tools", alice, tool_body)
    status2, pay = t.call("POST", "/api/v1/tools", alice, {
        "name": "mock_book_shipment", "description": "OQ", "risk_class": "high",
        "metadata": {"financial": True}})
    p.record("OQ-05", "A tenant administrator can register tools", "201", (status, status2),
             status == 201 and status2 == 201)

    status, agent = t.call("POST", "/api/v1/agents", alice, {
        "name": "oq-agent", "capabilities": ["quote"],
        "tool_ids": [quote.get("id"), pay.get("id")]})
    agent_id = agent.get("id")
    status, limited = t.call("POST", "/api/v1/agents", alice, {
        "name": "oq-limited", "capabilities": ["quote"], "tool_ids": [quote.get("id")]})

    # ---- segregation of duties
    status, model = t.call("POST", "/api/v1/models", alice, {
        "provider": "mock", "name": "mock-llm-1", "version": "1", "purpose": "OQ",
        "risk_tier": "low"})
    status, _ = t.call("POST", f"/api/v1/models/{model.get('id')}/approve", alice, {})
    p.record("OQ-06", "The person who registered a model cannot approve it", "403", status,
             status == 403)
    status, body = t.call("POST", f"/api/v1/models/{model.get('id')}/approve", bob, {})
    p.record("OQ-07", "A second person can approve the model, and is recorded as approver",
             "200, approved_by bob", (status, body.get("approved_by")),
             status == 200 and str(body.get("approved_by", "")).startswith("bob@"))
    for a in (agent_id, limited.get("id")):
        status, _ = t.call("POST", f"/api/v1/agents/{a}/validate", alice, {"note": "self"})
        self_refused = status == 403
        t.call("POST", f"/api/v1/agents/{a}/validate", bob, {"note": "OQ"})
        status, _ = t.call("POST", f"/api/v1/agents/{a}/activate", alice, {})
    p.record("OQ-08", "The creator of an agent cannot validate it; a second person can, "
             "after which it activates", "403 then 200", (self_refused, status),
             self_refused and status == 200)

    # ---- tenant isolation
    status, _ = t.call("GET", f"/api/v1/agents/{agent_id}", mallory)
    p.record("OQ-09", "Another tenant cannot read this tenant's agent", "404 or 403", status,
             status in (403, 404))
    status, listing = t.call("GET", "/api/v1/agents", mallory)
    ids = [a.get("id") for a in (listing.get("items") or [])]
    p.record("OQ-10", "Another tenant's listing does not include this tenant's agents",
             "not listed", ids, status == 200 and agent_id not in ids)

    # ---- least privilege and human oversight
    def invoke(tool: dict, who: str, agent: str, args: dict, approval: str | None = None):
        return t.call("POST", f"/api/v1/tools/{tool.get('id')}/invoke", who,
                      {"agent_id": agent, "args": args, "approval_id": approval})

    status, _ = invoke(pay, alice, limited.get("id"), {})
    p.record("OQ-11", "An agent cannot use a tool it was not granted", "403", status, status == 403)
    args = {"carrier": "oq", "price": 5}
    status, body = invoke(pay, alice, agent_id, args)
    approval = (body.get("detail") or {}).get("approval_id") if isinstance(body.get("detail"), dict) \
        else None
    p.record("OQ-12", "A high-risk action is held for human approval instead of running",
             "202 with an approval id", (status, approval), status == 202 and bool(approval))
    status, _ = t.call("POST", f"/api/v1/approvals/{approval}/approve", alice, {})
    p.record("OQ-13", "The requester cannot approve their own request", "403", status, status == 403)
    status, decided = t.call("POST", f"/api/v1/approvals/{approval}/approve", bob,
                             {"decided_by": "someone-else"})
    p.record("OQ-14", "The approver recorded is the authenticated caller, not a name in the request",
             "approved by bob", (status, decided.get("decided_by")),
             status == 200 and "bob@" in str(decided.get("decided_by"))
             and "someone-else" not in str(decided.get("decided_by")))
    status, _ = invoke(pay, alice, agent_id, {"carrier": "oq", "price": 5000}, approval)
    p.record("OQ-15", "An approval does not cover a call with different arguments",
             "not 200", status, status != 200)
    status, _ = invoke(pay, alice, agent_id, args, approval)
    first = status
    status, _ = invoke(pay, alice, agent_id, args, approval)
    p.record("OQ-16", "The approved call runs once; the approval cannot be used again",
             "200 then not 200", (first, status), first == 200 and status != 200)

    # ---- kill switch
    t.call("POST", "/api/v1/killswitch", alice, {"scope": "agent", "agent_id": agent_id,
                                                 "engaged": True})
    status, body = invoke(quote, alice, agent_id, {})
    t.call("POST", "/api/v1/killswitch", alice, {"scope": "agent", "agent_id": agent_id,
                                                 "engaged": False})
    status2, _ = invoke(quote, alice, agent_id, {})
    p.record("OQ-17", "An engaged kill switch stops the agent; releasing it restores service",
             "403 then 200", (status, status2), status == 403 and status2 == 200)

    # ---- governed execution and the record of it
    status, task = t.call("POST", "/api/v1/tasks", alice, {
        "goal": "get a quote", "agent_id": limited.get("id"), "input": {"args": {}}})
    status, done = t.call("POST", f"/api/v1/tasks/{task.get('id')}/execute", alice)
    p.record("OQ-18", "A governed task runs to completion", "completed",
             (status, done.get("status"), done.get("error")),
             status == 200 and done.get("status") == "completed")
    status, log = t.call("GET", "/api/v1/audit?limit=500", alice)
    kinds = {e.get("event_type") for e in (log.get("items") or [])}
    wanted = {"PolicyEvaluated", "ToolInvoked", "ApprovalGranted", "KillSwitchChanged",
              "ModelApproved"}
    p.record("OQ-19", "Decisions, tool calls, approvals and administrative actions are in the "
             "audit ledger", f"includes {sorted(wanted)}", sorted(wanted - kinds) or "all present",
             status == 200 and wanted <= kinds)
    status, verify = t.call("GET", "/api/v1/audit/verify", alice)
    p.record("OQ-20", "The audit ledger's hash chain and signatures verify",
             "ok with entries checked", verify,
             status == 200 and verify.get("ok") is True and verify.get("checked", 0) > 10)
    status, _ = t.call("GET", "/api/v1/audit?limit=5", mallory)
    status_v, other = t.call("GET", "/api/v1/audit?limit=500", mallory)
    foreign = [e for e in (other.get("items") or []) if e.get("tenant_id") == ta]
    p.record("OQ-21", "Another tenant cannot read this tenant's audit entries", "none visible",
             len(foreign), status_v == 200 and not foreign)
    status, _ = t.call("GET", "/api/v1/audit?limit=5", vera)
    status2, _ = t.call("DELETE", "/api/v1/audit/1/payload", vera)
    p.record("OQ-22", "A viewer cannot erase audit evidence", "403", status2, status2 == 403)


def write_reports(out: str, target: str, facts: dict, p: Protocol) -> str:
    started = dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat()
    failed = [r for r in p.results if r["result"] != "pass"]
    report = {"protocol_version": PROTOCOL_VERSION, "target": target, "executed_at": started,
              "executed_from": platform.node(), "installation": facts, "tests": p.results,
              "summary": {"total": len(p.results), "failed": len(failed)}}
    raw = json.dumps(report, indent=2, sort_keys=True, default=str)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    with open(out + ".json", "w", encoding="utf-8") as fh:
        fh.write(raw)

    def cell(text: object) -> str:
        return str(text).replace("|", "\\|").replace("\n", " ")

    lines = [
        "# Qualification record: Agent Control Plane", "",
        f"- Target: `{target}`", f"- Software version: `{facts.get('version')}`",
        f"- Image digest: `{facts.get('image_digest')}`", f"- Executed: {started}",
        f"- Protocol version: {PROTOCOL_VERSION}",
        f"- Result: **{'PASS' if not failed else 'FAIL'}** "
        f"({len(p.results) - len(failed)} of {len(p.results)} tests passed)",
        f"- SHA-256 of `{out}.json`: `{digest}`", "",
        "| Test | Requirement | Expected | Observed | Result |", "|---|---|---|---|---|"]
    lines += [f"| {r['id']} | {cell(r['requirement'])} | {cell(r['expected'])} | "
              f"{cell(r['observed'])} | {r['result']} |" for r in p.results]
    lines += ["", "## Deviations", "",
              "\n".join(f"- {r['id']}: {r['requirement']}" for r in failed) or "None.", "",
              "## Sign-off", "",
              "| Role | Name | Signature | Date |", "|---|---|---|---|",
              "| Executed by | | | |", "| Reviewed by (quality) | | | |",
              "| Approved by (system owner) | | | |", ""]
    with open(out + ".md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return digest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("url")
    ap.add_argument("admin_key", help="a platform administrator's credential")
    ap.add_argument("--ca", help="CA bundle for the service's TLS certificate")
    ap.add_argument("--out", default="validation-report")
    ap.add_argument("--image-digest", default="", help="digest of the deployed image, recorded as given")
    ap.add_argument("--iq-advisory", action="store_true",
                    help="report installation findings without failing on them "
                         "(a test or staging instance)")
    ap.add_argument("--skip-iq", action="store_true",
                    help="operational tests only (for example against a development instance)")
    args = ap.parse_args()

    target, protocol = Target(args.url, args.ca), Protocol()
    facts = {} if args.skip_iq else installation(target, protocol, args.admin_key, args.image_digest)
    if args.skip_iq:
        facts = {"version": target.call("GET", "/health")[1].get("version"),
                 "image_digest": args.image_digest or "not supplied", "iq": "skipped"}
    operation(target, protocol, args.admin_key)
    digest = write_reports(args.out, args.url, facts, protocol)
    failed = [r["id"] for r in protocol.results if r["result"] != "pass"]
    if args.iq_advisory:
        advisory = [i for i in failed if i.startswith("IQ-")]
        failed = [i for i in failed if not i.startswith("IQ-")]
        if advisory:
            print(f"\ninstallation findings (advisory): {', '.join(advisory)}")
    print(f"\n{'PASSED' if not failed else 'FAILED: ' + ', '.join(failed)}; "
          f"wrote {args.out}.json (sha256 {digest}) and {args.out}.md")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
