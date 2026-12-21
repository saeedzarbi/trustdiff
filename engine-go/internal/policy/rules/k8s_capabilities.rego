package trustdiff.k8s

import rego.v1

dangerous_caps := {"SYS_ADMIN", "NET_ADMIN", "ALL"}

deny contains msg if {
	some c in input.spec.template.spec.containers
	sc := object.get(c, "securityContext", {})
	caps := object.get(sc, "capabilities", {})
	add := object.get(caps, "add", [])
	some cap in add
	dangerous_caps[cap]
	msg := sprintf("container %q adds dangerous capability %q", [c.name, cap])
}