package trustdiff.k8s

import rego.v1

deny contains msg if {
	input.spec.template.spec.automountServiceAccountToken == true
	msg := "automountServiceAccountToken is enabled on workload template"
}