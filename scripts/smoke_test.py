#!/usr/bin/env python3
"""Post-install verification against a running control plane.

    scripts/smoke_test.py https://acp.example.internal <bootstrap-or-platform-admin-key>

Uses only the standard library. It creates a throwaway tenant, then checks
that: unauthenticated calls are refused; a model and an agent each need a
second person's sign-off; a governed task runs end to end; and the audit
ledger verifies. Exit status 0 only if every check passes.
"""

from __future__ import annotations

import json
import ssl
import sys
import urllib.error
import urllib.request
import uuid


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    base, admin_key = sys.argv[1].rstrip("/"), sys.argv[2]
    ca_file = sys.argv[3] if len(sys.argv) > 3 else None
    tenant = f"smoke-{uuid.uuid4().hex[:8]}"
    context = ssl.create_default_context(cafile=ca_file) if base.startswith("https") else None

    def call(method: str, path: str, key: str | None = None, body: dict | None = None,
             tenant_header: bool = False) -> tuple[int, dict]:
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        if tenant_header:
            headers["X-Tenant-ID"] = tenant
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30, context=context) as resp:  # noqa: S310
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, {"raw": raw.decode(errors="replace")}

    failures: list[str] = []

    def check(name: str, ok: bool, detail: object = "") -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  {detail}" if not ok else ""))
        if not ok:
            failures.append(name)

    status, _ = call("GET", "/health")
    check("service is up", status == 200, status)
    status, _ = call("GET", "/api/v1/agents")
    check("unauthenticated request is refused", status == 401, status)

    keys = {}
    for who in ("alice", "bob"):
        status, body = call("POST", "/api/v1/api-keys", admin_key,
                            {"principal": f"{who}@{tenant}", "role": "tenant_admin"},
                            tenant_header=True)
        check(f"credential minted for {who}", status == 201, body)
        keys[who] = body.get("api_key", "")
    alice, bob = keys["alice"], keys["bob"]

    status, tool = call("POST", "/api/v1/tools", alice, {
        "name": "mock_get_quote", "description": "smoke test", "risk_class": "low",
        "cost_per_call": 0.01})
    check("tool registered", status == 201, tool)
    status, agent = call("POST", "/api/v1/agents", alice, {
        "name": "smoke-agent", "capabilities": ["quote"], "tool_ids": [tool.get("id")]})
    check("agent registered", status == 201, agent)
    agent_id = agent.get("id")

    # Production only runs agents on models a second person has approved.
    status, model = call("POST", "/api/v1/models", alice, {
        "provider": "mock", "name": "mock-llm-1", "version": "1", "purpose": "smoke test",
        "risk_tier": "low"})
    check("model registered in the inventory", status == 201, model)
    status, body = call("POST", f"/api/v1/models/{model.get('id')}/approve", alice,
                        {"validation": {"note": "self"}})
    check("registrant cannot approve their own model", status == 403, body)
    status, body = call("POST", f"/api/v1/models/{model.get('id')}/approve", bob,
                        {"validation": {"note": "smoke"}})
    check("second person approves the model", status == 200, body)

    status, body = call("POST", f"/api/v1/agents/{agent_id}/validate", alice, {"note": "self"})
    check("creator cannot validate their own agent", status == 403, body)
    status, body = call("POST", f"/api/v1/agents/{agent_id}/validate", bob, {"note": "smoke"})
    check("second person validates the agent", status == 200, body)
    status, body = call("POST", f"/api/v1/agents/{agent_id}/activate", alice, {})
    check("agent activated", status == 200, body)

    status, task = call("POST", "/api/v1/tasks", alice, {
        "goal": "get a quote", "agent_id": agent_id, "input": {"args": {}}})
    check("task created", status == 201, task)
    status, done = call("POST", f"/api/v1/tasks/{task.get('id')}/execute", alice)
    check("governed task completed", status == 200 and done.get("status") == "completed", done)

    status, verify = call("GET", "/api/v1/audit/verify", alice)
    check("audit ledger verifies", status == 200 and verify.get("ok") is True
          and verify.get("checked", 0) > 5, verify)
    status, other = call("GET", f"/api/v1/agents/{agent_id}", admin_key)
    check("bootstrap key without a tenant cannot read it", status in (400, 403, 404), status)

    print(f"\n{'PASSED' if not failures else 'FAILED: ' + ', '.join(failures)} (tenant {tenant})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
