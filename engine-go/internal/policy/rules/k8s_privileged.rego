package trustdiff.k8s

import rego.v1

# Flags containers that request privileged mode.
deny contains msg if {
	some c in input.spec.template.spec.containers
	c.securityContext.privileged == true
	msg := sprintf("container %q runs privileged", [c.name])
}
