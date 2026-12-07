# Credentials as code: the Cloudflare tokens the DNS pipeline uses, and the GitHub secrets that hold them.
#
# This root is run by the owner, locally, through `python3 -m bootstrap.run`. No workflow ever applies it.
# Its state holds live token values, so it lives in its own private bucket that no CI token can reach, and
# it is encrypted on the owner's machine before it is uploaded.

terraform {
  required_version = "= 1.13.2"

  required_providers {
    cloudflare = {
      source  = "registry.terraform.io/cloudflare/cloudflare"
      version = "= 5.28.1"
    }
    github = {
      source  = "registry.terraform.io/integrations/github"
      version = "= 6.13.0"
    }
  }

  # Bucket, key and endpoint are supplied by the wrapper at init time.
  backend "s3" {}

  # The key provider, the method and the passphrase arrive only in TF_ENCRYPTION, which the wrapper builds
  # from Bitwarden. Without it OpenTofu cannot plan or apply here, so state is never written in the clear.
  encryption {
    state {
      enforced = true
    }
    plan {
      enforced = true
    }
  }
}

provider "cloudflare" {}

# Owner and token come from GITHUB_OWNER and GITHUB_TOKEN.
provider "github" {}
