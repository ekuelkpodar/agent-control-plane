# Tests for the regulatory packs. Run: opa test integrations/opa/policies/
package acp.packs_test

import rego.v1

import data.acp.authz

tool(id, metadata) := {"id": id, "name": id, "risk_class": "low", "metadata": metadata}

call(packs, t, extra) := object.union({
	"kind": "tool_invoke", "tenant_id": "t1",
	"agent": {"id": "a1", "tool_ids": [t.id]},
	"tools": [t], "args": {}, "tenant_policy": {"packs": packs},
}, extra)

decision(packs, t, extra) := r.decision if {
	r := authz.result with input as call(packs, t, extra)
}

# ---- composition
test_packs_do_nothing_unless_enabled if {
	t := tool("t1", {"data_classes": ["cardholder_data"]})
	decision([], t, {}) == "allow"
	decision(["pci"], t, {}) == "deny"
}

test_unknown_pack_denies if {
	r := authz.result with input as call(["pci", "no_such_pack"], tool("t1", {}), {})
	r.decision == "deny"
	r.policy_refs == ["platform.guardrail.pack_missing"]
}

test_pack_denial_names_the_pack_and_the_rule if {
	r := authz.result with input as call(["pci"], tool("t1", {"data_classes": ["cardholder_data"]}), {})
	r.decision == "deny"
	r.policy_refs == ["pack.pci"]
	startswith(r.reasons[0], "pci: ")
}

test_platform_guardrails_still_win if {
	t := tool("t1", {"pci_scope": true})
	r := authz.result with input as object.union(call(["pci"], t, {}), {"agent": {"id": "a1", "tool_ids": []}})
	r.policy_refs == ["platform.guardrail.least_privilege"]
}

test_approved_plan_covers_pack_approval_but_not_pack_denial if {
	t := tool("t1", {"financial_reporting": true})
	plan := {"plan_approval": {"status": "approved", "tool_ids": ["t1"]}}
	decision(["sox"], t, {}) == "require_approval"
	decision(["sox"], t, plan) == "allow"
	chd := tool("t1", {"data_classes": ["cardholder_data"]})
	decision(["pci"], chd, plan) == "deny"
}

# ---- pci
test_pci_card_number_outside_scope_denied if {
	args := {"args": {"note": "card 4111 1111 1111 1111 on file", "nested": {"x": ["ok"]}}}
	decision(["pci"], tool("t1", {}), args) == "deny"
	decision(["pci"], tool("t1", {"pci_scope": true}), args) == "allow"
	decision(["pci"], tool("t1", {}), {"args": {"note": "order 12345", "phone": "+44 20 7946 0958"}}) == "allow"
}

test_pci_nested_card_number_found if {
	args := {"args": {"items": [{"memo": "pan=5500005555555559"}]}}
	decision(["pci"], tool("t1", {}), args) == "deny"
}

test_pci_bulk_cardholder_access_needs_approval if {
	t := tool("t1", {"pci_scope": true, "data_classes": ["cardholder_data"], "bulk": true})
	decision(["pci"], t, {}) == "require_approval"
}

# ---- hipaa
test_hipaa_external_tool_needs_baa if {
	ext := {"http": {"url": "https://api.example/x"}}
	phi := {"data_classification": "phi"}
	decision(["hipaa"], tool("t1", ext), phi) == "deny"
	decision(["hipaa"], tool("t1", object.union(ext, {"baa": true})), phi) == "allow"
	decision(["hipaa"], tool("t1", ext), {"data_classification": "internal"}) == "allow"
	decision(["hipaa"], tool("t1", {}), phi) == "allow"
}

test_hipaa_tool_declared_as_phi_is_covered_without_task_label if {
	t := tool("t1", {"data_classes": ["phi"], "http": {"url": "https://api.example/x"}})
	decision(["hipaa"], t, {}) == "deny"
}

test_hipaa_plain_http_denied if {
	t := tool("t1", {"data_classes": ["phi"], "baa": true,
		"http": {"url": "http://api.example/x"}, "egress": {"allow_http": true}})
	decision(["hipaa"], t, {}) == "deny"
}

test_hipaa_disclosure_and_bulk_need_approval if {
	decision(["hipaa"], tool("t1", {"data_classes": ["phi"], "disclosure": true}), {}) == "require_approval"
	decision(["hipaa"], tool("t1", {"data_classes": ["phi"], "bulk": true}), {}) == "require_approval"
}

# ---- sox
test_sox_financial_write_needs_approval_and_a_plan if {
	t := tool("t1", {"data_classes": ["financial_records"]})
	decision(["sox"], t, {}) == "require_approval"
	decision(["sox"], t, {"kind": "tool_invoke_direct"}) == "deny"
	decision(["sox"], tool("t1", {"financial_reporting": true, "read_only": true}), {}) == "allow"
}

# ---- eu ai act
test_ai_act_prohibited_practice_denied if {
	r := authz.result with input as call(["eu_ai_act"], tool("t1", {"ai_act_practice": "social_scoring"}), {})
	r.decision == "deny"
	contains(r.reasons[0], "Art. 5")
	decision(["eu_ai_act"], tool("t1", {"ai_act_practice": "spam_filtering"}), {}) == "allow"
}

test_ai_act_high_risk_agent_needs_oversight if {
	hr := {"tenant_policy": {"packs": ["eu_ai_act"], "eu_ai_act": {"high_risk_agent_ids": ["a1"]}}}
	other := {"tenant_policy": {"packs": ["eu_ai_act"], "eu_ai_act": {"high_risk_agent_ids": ["zz"]}}}
	decision(["eu_ai_act"], tool("t1", {}), hr) == "require_approval"
	decision(["eu_ai_act"], tool("t1", {"read_only": true}), hr) == "allow"
	decision(["eu_ai_act"], tool("t1", {}), other) == "allow"
}

test_several_packs_report_all_reasons if {
	t := tool("t1", {"data_classes": ["cardholder_data", "phi"], "http": {"url": "https://x.example"}})
	r := authz.result with input as call(["pci", "hipaa"], t, {})
	r.decision == "deny"
	count(r.reasons) == 2
}
