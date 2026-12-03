# SOX IT general controls pack. Enable with {"packs": ["sox"]}.
#
# Tool metadata it reads:
#   financial_reporting: true  or data_classes: [..., "financial_records"]
#   read_only: true            the tool cannot change anything
#
# Approval in this product is always by someone other than the requester, so
# requiring approval is what enforces segregation of duties here.
# A starting point, not an attestation. Review it with your auditors.
package acp.packs.sox

import rego.v1

tools contains t if {
	some t in object.get(input, "tools", [])
	t != null
}

meta(t) := object.get(t, "metadata", {})

data_classes(t) := object.get(meta(t), "data_classes", [])

flag(t, name) if object.get(meta(t), name, false) == true

financial_record(t) if flag(t, "financial_reporting")

financial_record(t) if "financial_records" in data_classes(t)

writes(t) if not flag(t, "read_only")

deny contains "change to financial records outside a planned task (ITGC change management)" if {
	input.kind == "tool_invoke_direct"
	some t in tools
	financial_record(t)
	writes(t)
}

require_approval contains "change to financial records needs an approver other than the requester (SOX 404, segregation of duties)" if {
	some t in tools
	financial_record(t)
	writes(t)
}
