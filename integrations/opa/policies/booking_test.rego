# Unit tests for the platform guardrails. Run: opa test integrations/opa/policies/
package acp.authz_test

import rego.v1

import data.acp.authz

tool(id, extra) := object.union({"id": id, "name": id, "risk_class": "low", "metadata": {}}, extra)

agent(tool_ids) := {"id": "a1", "tool_ids": tool_ids}

test_granted_low_risk_tool_allowed if {
	r := authz.result with input as {"kind": "tool_invoke", "tenant_id": "t1",
		"agent": agent(["t-echo"]), "tools": [tool("t-echo", {})], "args": {}}
	r.decision == "allow"
}

test_ungranted_tool_denied if {
	r := authz.result with input as {"kind": "tool_invoke", "tenant_id": "t1",
		"agent": agent([]), "tools": [tool("t-echo", {})], "args": {}}
	r.decision == "deny"
	r.policy_refs == ["platform.guardrail.least_privilege"]
}

test_cross_tenant_argument_denied if {
	r := authz.result with input as {"kind": "tool_invoke", "tenant_id": "t1",
		"agent": agent(["t-echo"]), "tools": [tool("t-echo", {})], "args": {"tenant_id": "t2"}}
	r.decision == "deny"
}

test_financial_tool_requires_approval if {
	r := authz.result with input as {"kind": "tool_invoke", "tenant_id": "t1",
		"agent": agent(["t-pay"]), "tools": [tool("t-pay", {"metadata": {"financial": true}})], "args": {}}
	r.decision == "require_approval"
}

test_approved_plan_covers_its_tools_only if {
	base := {"kind": "tool_invoke", "tenant_id": "t1", "agent": agent(["t-pay"]),
		"tools": [tool("t-pay", {"metadata": {"financial": true}})], "args": {}}
	covered := authz.result with input as object.union(base,
		{"plan_approval": {"status": "approved", "tool_ids": ["t-pay"]}})
	covered.decision == "allow"
	other := authz.result with input as object.union(base,
		{"plan_approval": {"status": "approved", "tool_ids": ["t-other"]}})
	other.decision == "require_approval"
}

test_tenant_denylist_beats_approval if {
	r := authz.result with input as {"kind": "tool_invoke", "tenant_id": "t1",
		"agent": agent(["t-pay"]), "tools": [tool("t-pay", {"metadata": {"financial": true}})],
		"args": {}, "tenant_policy": {"deny_tool_ids": ["t-pay"]},
		"plan_approval": {"status": "approved", "tool_ids": ["t-pay"]}}
	r.decision == "deny"
}

test_unknown_kind_denied_by_default if {
	r := authz.result with input as {"kind": "something_new", "tenant_id": "t1"}
	r.decision == "deny"
}
