# EU AI Act pack. Enable with {"packs": ["eu_ai_act"]}. Name the agents that
# are part of a high-risk AI system in the tenant policy:
#   {"packs": ["eu_ai_act"], "eu_ai_act": {"high_risk_agent_ids": ["..."]}}
#
# Tool metadata it reads:
#   ai_act_practice: "<name>"  declares what the tool does, see `prohibited`
#   read_only: true
#
# Whether a system is high-risk, and whether a practice is prohibited, are
# legal classifications you make. This pack enforces what you declared.
package acp.packs.eu_ai_act

import rego.v1

tools contains t if {
	some t in object.get(input, "tools", [])
	t != null
}

meta(t) := object.get(t, "metadata", {})

data_classes(t) := object.get(meta(t), "data_classes", [])

flag(t, name) if object.get(meta(t), name, false) == true

prohibited := {
	"social_scoring",
	"subliminal_manipulation",
	"exploitation_of_vulnerabilities",
	"untargeted_facial_scraping",
	"emotion_recognition_workplace_education",
	"biometric_categorisation_sensitive",
	"individual_predictive_policing",
	"realtime_remote_biometric_identification",
}

cfg := object.get(object.get(input, "tenant_policy", {}), "eu_ai_act", {})

high_risk_agent if input.agent.id in object.get(cfg, "high_risk_agent_ids", [])

deny contains msg if {
	some t in tools
	practice := object.get(meta(t), "ai_act_practice", "")
	practice in prohibited
	msg := sprintf("tool is declared as a prohibited practice: %s (Art. 5)", [practice])
}

require_approval contains "high-risk AI system: an action with effect needs human oversight (Art. 14)" if {
	high_risk_agent
	some t in tools
	not flag(t, "read_only")
}
