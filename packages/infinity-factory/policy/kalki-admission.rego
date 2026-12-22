package kalki.admission

default allow := false

deny contains msg if {
  input.kind == "Deployment"
  some container in input.spec.template.spec.containers
  endswith(container.image, ":stub")
  msg := sprintf("stub image rejected: %s", [container.name])
}

deny contains msg if {
  input.kind == "Deployment"
  object.get(input.metadata.annotations, "kalki.io/lineage", "") != "01101983"
  msg := "missing required kalki.io/lineage annotation"
}

deny contains msg if {
  input.kind == "Deployment"
  some container in input.spec.template.spec.containers
  not startswith(container.image, "ghcr.io/")
  msg := sprintf("image must come from approved registry: %s", [container.name])
}

allow if count(deny) == 0
