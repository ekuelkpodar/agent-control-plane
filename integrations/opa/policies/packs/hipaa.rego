# HIPAA pack. Enable per tenant with {"packs": ["hipaa"]} in the tenant policy.
#
# A call touches PHI when the task's data_classification is "phi" or the tool
# lists "phi" in data_classes. Tool metadata it reads:
#   baa: true                  a business associate agreement covers the service
#   disclosure: true           sends PHI outside the covered entity
#   bulk: true
#
# A starting point, not a statement of HIPAA compliance. Review it with your
# privacy officer.
package acp.packs.hipaa

import rego.v1

tools contains t if {
	some t in object.get(input, "tools", [])
	t != null
}

meta(t) := object.get(t, "metadata", {})

data_classes(t) := object.get(meta(t), "data_classes", [])

flag(t, name) if object.get(meta(t), name, false) == true

phi_call if lower(object.get(input, "data_classification", "")) == "phi"

touches_phi(t) if "phi" in data_classes(t)

touches_phi(_) if phi_call

external(t) if object.get(meta(t), "http", null) != null

deny contains "PHI sent to an external service with no business associate agreement on record (45 CFR 164.308(b), 164.502(e))" if {
	some t in tools
	touches_phi(t)
	external(t)
	not flag(t, "baa")
}

deny contains "PHI sent over plain HTTP (45 CFR 164.312(e))" if {
	some t in tools
	touches_phi(t)
	object.get(object.get(meta(t), "egress", {}), "allow_http", false) == true
}

require_approval contains "disclosure of PHI outside the covered entity (45 CFR 164.508, 164.528)" if {
	some t in tools
	touches_phi(t)
	flag(t, "disclosure")
}

require_approval contains "bulk access to PHI exceeds minimum necessary (45 CFR 164.502(b))" if {
	some t in tools
	touches_phi(t)
	flag(t, "bulk")
}
