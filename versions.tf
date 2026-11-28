terraform {
  required_version = "= 1.13.2"

  required_providers {
    cloudflare = {
      source  = "registry.terraform.io/cloudflare/cloudflare"
      version = "= 5.28.1"
    }
  }
}

provider "cloudflare" {}
