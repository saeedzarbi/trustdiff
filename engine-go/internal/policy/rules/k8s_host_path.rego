package trustdiff.k8s

import rego.v1

deny contains msg if {
	some v in input.spec.template.spec.volumes
	v.hostPath
	msg := sprintf("hostPath volume mount detected (%v)", [v.name])
}