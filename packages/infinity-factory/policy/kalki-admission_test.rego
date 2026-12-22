package kalki.admission

test_rejects_stub_image if {
  not allow with input as {
    "kind": "Deployment",
    "metadata": {"annotations": {"kalki.io/lineage": "01101983"}},
    "spec": {"template": {"spec": {"containers": [{"name": "api", "image": "ghcr.io/kalki/api:stub"}]}}}
  }
}

test_allows_lineage_and_registry_pinned_image if {
  allow with input as {
    "kind": "Deployment",
    "metadata": {"annotations": {"kalki.io/lineage": "01101983"}},
    "spec": {"template": {"spec": {"containers": [{"name": "api", "image": "ghcr.io/kalki/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}}}
  }
}

test_rejects_mutable_tag if {
  not allow with input as {
    "kind": "Deployment",
    "metadata": {"annotations": {"kalki.io/lineage": "01101983"}},
    "spec": {"template": {"spec": {"containers": [{"name": "api", "image": "ghcr.io/kalki/api:0.1.0"}]}}}
  }
}
