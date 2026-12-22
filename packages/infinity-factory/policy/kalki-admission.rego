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

deny contains msg if {
  input.kind == "Deployment"
  some container in input.spec.template.spec.containers
  not contains(container.image, "@sha256:")
  msg := sprintf("image must be digest-pinned: %s", [container.name])
}

deny contains msg if {
  input.kind == "Deployment"
  containers := object.get(object.get(object.get(object.get(input, "spec", {}), "template", {}), "spec", {}), "containers", null)
  not is_array(containers)
  msg := "deployment must declare a container list"
}

deny contains msg if {
  input.kind == "Deployment"
  containers := object.get(object.get(object.get(object.get(input, "spec", {}), "template", {}), "spec", {}), "containers", [])
  is_array(containers)
  count(containers) == 0
  msg := "deployment container list must not be empty"
}

deny contains msg if {
  input.kind == "Deployment"
  some container in input.spec.template.spec.containers
  image := object.get(container, "image", null)
  not is_string(image)
  msg := sprintf("container image must be a string: %s", [object.get(container, "name", "unknown")])
}
