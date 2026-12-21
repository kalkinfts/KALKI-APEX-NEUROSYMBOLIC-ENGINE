terraform {
  required_version = ">= 1.8.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 6.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = ">= 4.52, < 5.0"
    }
    equinix = {
      source  = "equinix/equinix"
      version = ">= 4.12.1, < 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_provider_region
}

# Reads CLOUDFLARE_API_TOKEN from the environment.
provider "cloudflare" {}

# Reads METAL_AUTH_TOKEN from the environment; no token is stored in tfvars.
provider "equinix" {}
