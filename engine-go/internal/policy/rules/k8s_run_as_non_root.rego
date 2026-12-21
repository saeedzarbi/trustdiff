package trustdiff.k8s

import rego.v1

deny contains msg if {
	some c in input.spec.template.spec.containers
	sc := object.get(c, "securityContext", {})
	run_as_non_root := object.get(sc, "runAsNonRoot", false)
	run_as_user := object.get(sc, "runAsUser", -1)
	not run_as_non_root == true
	msg := sprintf("container %q missing runAsNonRoot: true", [c.name])
}

deny contains msg if {
	some c in input.spec.template.spec.containers
	sc := object.get(c, "securityContext", {})
	run_as_user := object.get(sc, "runAsUser", -1)
	run_as_user == 0
	msg := sprintf("container %q runs as root (runAsUser 0)", [c.name])
}