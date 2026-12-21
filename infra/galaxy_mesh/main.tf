variable "repo_id" {
  type        = string
  description = "Immutable repository identifier for the deployment manifest."
}

variable "branch" {
  type        = string
  description = "Reviewed source branch."
}

variable "state_hash" {
  type        = string
  description = "SHA-256 digest of the signed deployment manifest."
  validation {
    condition     = can(regex("^[a-f0-9]{64}$", var.state_hash))
    error_message = "state_hash must be a 64-character lowercase SHA-256 hex digest."
  }
}

locals {
  deployment_manifest = {
    repo_id    = var.repo_id
    branch     = var.branch
    state_hash = var.state_hash
    policy     = "plan-only"
  }
}
