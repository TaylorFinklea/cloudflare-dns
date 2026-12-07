variable "account_id" {
  description = "Cloudflare account that owns the zones and the state bucket."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.account_id))
    error_message = "account_id must be a 32-character hexadecimal Cloudflare account ID."
  }
}

variable "write_zone_ids" {
  description = "Zones the write token may change: exactly the zones the sealed DNS source adopts."
  type        = list(string)

  validation {
    condition     = length(var.write_zone_ids) > 0 && alltrue([for id in var.write_zone_ids : can(regex("^[0-9a-f]{32}$", id))])
    error_message = "write_zone_ids must be a non-empty list of 32-character hexadecimal zone IDs."
  }
}

variable "state_bucket" {
  description = "R2 bucket holding the DNS pipeline's state. The CI storage tokens are limited to it."
  type        = string
}

variable "state_key" {
  description = "Object key of the DNS pipeline's state."
  type        = string
}

variable "repository" {
  description = "Repository name, without the owner."
  type        = string
}

variable "rotation" {
  description = "Generation label. Changing it replaces every token and updates every secret."
  type        = string

  validation {
    condition     = can(regex("^[0-9A-Za-z]{1,20}$", var.rotation))
    error_message = "rotation must be 1 to 20 letters or digits."
  }
}

data "cloudflare_account_api_token_permission_groups_list" "all" {
  account_id = var.account_id
  max_items  = 1000
}

locals {
  environments = ["dns-plan", "dns-apply", "dns-preview"]

  # Every permission group this root grants, matched by exact name. A name that matches zero or several
  # groups stops the plan (see the precondition below) instead of granting something unintended.
  group_ids = {
    for name in ["Zone Read", "DNS Read", "DNS Write", "Workers R2 Storage Bucket Item Read", "Workers R2 Storage Bucket Item Write"] :
    name => [for group in data.cloudflare_account_api_token_permission_groups_list.all.result : group.id if group.name == name && group.is_selectable != false]
  }

  every_zone    = jsonencode({ "com.cloudflare.api.account.${var.account_id}" = { "com.cloudflare.api.account.zone.*" = "*" } })
  managed_zones = jsonencode({ for id in var.write_zone_ids : "com.cloudflare.api.account.zone.${id}" => "*" })
  # The DNS pipeline addresses the bucket through the default R2 endpoint, so the default jurisdiction.
  state_bucket = jsonencode({ "com.cloudflare.edge.r2.bucket.${var.account_id}_default_${var.state_bucket}" = "*" })

  tokens = {
    # Inventory must see every zone in the account, or scope reconciliation is incomplete.
    dns-read = { groups = ["Zone Read", "DNS Read"], resources = local.every_zone }
    # Writes are limited to the zones the reviewed source adopts.
    dns-write = { groups = ["Zone Read", "DNS Write"], resources = local.managed_zones }
    # Plan and apply lock and write state. A preview only reads it.
    r2-plan    = { groups = ["Workers R2 Storage Bucket Item Write"], resources = local.state_bucket }
    r2-apply   = { groups = ["Workers R2 Storage Bucket Item Write"], resources = local.state_bucket }
    r2-preview = { groups = ["Workers R2 Storage Bucket Item Read"], resources = local.state_bucket }
  }

  role = { dns-plan = "PLAN", dns-apply = "APPLY", dns-preview = "PREVIEW" }

  # Keys and metadata are static and not secret, so they are safe to iterate over. The values are looked up
  # inside the resource.
  secrets = merge(
    { for env in local.environments : "${env}/DNS_${local.role[env]}_CLOUDFLARE_READ_TOKEN" => { environment = env, kind = "dns-read" } },
    { "dns-apply/DNS_APPLY_CLOUDFLARE_WRITE_TOKEN" = { environment = "dns-apply", kind = "dns-write" } },
    { for env in local.environments : "${env}/DNS_${local.role[env]}_R2_ACCESS_KEY_ID" => { environment = env, kind = "r2-id" } },
    { for env in local.environments : "${env}/DNS_${local.role[env]}_R2_SECRET_ACCESS_KEY" => { environment = env, kind = "r2-secret" } },
    { for env in local.environments : "${env}/R2_ACCOUNT_ID" => { environment = env, kind = "account" } },
    { for env in local.environments : "${env}/R2_STATE_BUCKET" => { environment = env, kind = "bucket" } },
    { for env in local.environments : "${env}/R2_STATE_KEY" => { environment = env, kind = "key" } },
  )
}

resource "terraform_data" "rotation" {
  input = var.rotation
}

resource "cloudflare_account_token" "ci" {
  for_each = local.tokens

  account_id = var.account_id
  # Cloudflare rejects two active tokens with one name, so the generation is part of it.
  name = "cloudflare-dns ${each.key} ${var.rotation}"

  policies = [{
    effect = "allow"
    # An ambiguous or missing name is stopped by the precondition below, not by an evaluation error here.
    permission_groups = [for name in each.value.groups : { id = try(local.group_ids[name][0], "") }]
    resources         = each.value.resources
  }]

  lifecycle {
    # A new generation exists, and the secrets point at it, before the old one is revoked.
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.rotation]

    precondition {
      condition     = alltrue([for name in each.value.groups : length(local.group_ids[name]) == 1])
      error_message = "A Cloudflare permission group name matched no selectable group or more than one; refusing to guess."
    }

    precondition {
      condition     = length(data.cloudflare_account_api_token_permission_groups_list.all.result) < 1000
      error_message = "The permission group list may be truncated, so a name match cannot be trusted."
    }
  }
}

resource "github_actions_environment_secret" "ci" {
  for_each = local.secrets

  repository  = var.repository
  environment = each.value.environment
  secret_name = split("/", each.key)[1]

  # An R2 access key ID is the token's ID, and its secret is the SHA-256 of the token's value.
  value = {
    "dns-read"  = cloudflare_account_token.ci["dns-read"].value
    "dns-write" = cloudflare_account_token.ci["dns-write"].value
    "r2-id"     = cloudflare_account_token.ci["r2-${trimprefix(each.value.environment, "dns-")}"].id
    "r2-secret" = sha256(cloudflare_account_token.ci["r2-${trimprefix(each.value.environment, "dns-")}"].value)
    "account"   = var.account_id
    "bucket"    = var.state_bucket
    "key"       = var.state_key
  }[each.value.kind]
}

output "rotation" {
  description = "The generation currently applied. The wrapper reads it so a plain apply never rotates."
  value       = var.rotation
}
