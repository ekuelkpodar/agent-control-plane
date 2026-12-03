# PCI DSS pack. Enable per tenant with {"packs": ["pci"]} in the tenant policy.
#
# Tool metadata it reads:
#   pci_scope: true            the tool is inside the cardholder data environment
#   data_classes: [..., "cardholder_data"]
#   bulk: true                 returns or changes many records at once
#
# This is a starting point written by the authors of the software, not a
# statement of PCI DSS compliance. Review it with your QSA.
package acp.packs.pci

import rego.v1

tools contains t if {
	some t in object.get(input, "tools", [])
	t != null
}

meta(t) := object.get(t, "metadata", {})

data_classes(t) := object.get(meta(t), "data_classes", [])

flag(t, name) if object.get(meta(t), name, false) == true

# 13 to 19 digits, optionally grouped with spaces or dashes.
pan_like(v) if regex.match(`(^|[^0-9])([0-9][ -]?){12,18}[0-9]([^0-9]|$)`, v)

arg_strings contains v if {
	walk(object.get(input, "args", {}), [_, v])
	is_string(v)
}

deny contains "card number passed to a tool outside the cardholder data environment (PCI DSS 3.4, 4.2)" if {
	some t in tools
	not flag(t, "pci_scope")
	some v in arg_strings
	pan_like(v)
}

deny contains "tool handles cardholder data but is not marked pci_scope (PCI DSS 1.2, 7.2)" if {
	some t in tools
	"cardholder_data" in data_classes(t)
	not flag(t, "pci_scope")
}

require_approval contains "bulk access to cardholder data (PCI DSS 7.2, 10.2)" if {
	some t in tools
	"cardholder_data" in data_classes(t)
	flag(t, "bulk")
}
