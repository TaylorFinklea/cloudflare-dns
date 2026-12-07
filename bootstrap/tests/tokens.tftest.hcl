# Runs with mocked providers: no Cloudflare or GitHub credentials, and nothing is created anywhere.

mock_provider "cloudflare" {}
mock_provider "github" {}

override_data {
  target = data.cloudflare_account_api_token_permission_groups_list.all
  values = {
    result = [
      { id = "group-zone-read", name = "Zone Read", category = "", is_selectable = true, scopes = ["com.cloudflare.api.account.zone"] },
      { id = "group-dns-read", name = "DNS Read", category = "", is_selectable = true, scopes = ["com.cloudflare.api.account.zone"] },
      { id = "group-dns-write", name = "DNS Write", category = "", is_selectable = true, scopes = ["com.cloudflare.api.account.zone"] },
      { id = "group-r2-item-read", name = "Workers R2 Storage Bucket Item Read", category = "", is_selectable = true, scopes = ["com.cloudflare.edge.r2.bucket"] },
      { id = "group-r2-item-write", name = "Workers R2 Storage Bucket Item Write", category = "", is_selectable = true, scopes = ["com.cloudflare.edge.r2.bucket"] },
      # Near misses that must not be picked up by a loose match.
      { id = "group-r2-account-write", name = "Workers R2 Storage Write", category = "", is_selectable = true, scopes = ["com.cloudflare.api.account"] },
      { id = "group-zone-write", name = "Zone Write", category = "", is_selectable = true, scopes = ["com.cloudflare.api.account.zone"] },
      # A same-named group that cannot be selected must be ignored, not treated as ambiguous.
      { id = "group-dns-read-legacy", name = "DNS Read", category = "", is_selectable = false, scopes = ["com.cloudflare.api.account.zone"] },
    ]
  }
}

variables {
  account_id     = "0123456789abcdef0123456789abcdef"
  write_zone_ids = ["c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0", "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7"]
  state_bucket   = "example-dns-state"
  state_key      = "dns/production.tfstate"
  repository     = "cloudflare-dns"
  rotation       = "1"
}

run "five_least_privilege_tokens" {
  command = apply

  assert {
    condition     = sort(keys(cloudflare_account_token.ci)) == tolist(["dns-read", "dns-write", "r2-apply", "r2-plan", "r2-preview"])
    error_message = "Exactly the five expected tokens must be managed."
  }

  assert {
    condition     = cloudflare_account_token.ci["dns-write"].name == "cloudflare-dns dns-write 1"
    error_message = "Token names must carry the role and the generation."
  }

  assert {
    condition     = [for group in cloudflare_account_token.ci["dns-read"].policies[0].permission_groups : group.id] == ["group-zone-read", "group-dns-read"]
    error_message = "The read token must hold Zone Read and DNS Read only."
  }

  assert {
    condition     = [for group in cloudflare_account_token.ci["dns-write"].policies[0].permission_groups : group.id] == ["group-zone-read", "group-dns-write"]
    error_message = "The write token must hold Zone Read and DNS Write only."
  }

  assert {
    condition = jsondecode(cloudflare_account_token.ci["dns-read"].policies[0].resources) == {
      "com.cloudflare.api.account.0123456789abcdef0123456789abcdef" = { "com.cloudflare.api.account.zone.*" = "*" }
    }
    error_message = "The read token must cover every zone in the account."
  }

  assert {
    condition = jsondecode(cloudflare_account_token.ci["dns-write"].policies[0].resources) == {
      "com.cloudflare.api.account.zone.c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0" = "*"
      "com.cloudflare.api.account.zone.e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7" = "*"
    }
    error_message = "The write token must be limited to the adopted zones."
  }

  assert {
    condition = alltrue([
      for role in ["r2-plan", "r2-apply", "r2-preview"] :
      jsondecode(cloudflare_account_token.ci[role].policies[0].resources) == {
        "com.cloudflare.edge.r2.bucket.0123456789abcdef0123456789abcdef_default_example-dns-state" = "*"
      }
    ])
    error_message = "Every storage token must be limited to the one state bucket."
  }

  assert {
    condition = (
      cloudflare_account_token.ci["r2-plan"].policies[0].permission_groups[0].id == "group-r2-item-write" &&
      cloudflare_account_token.ci["r2-apply"].policies[0].permission_groups[0].id == "group-r2-item-write" &&
      cloudflare_account_token.ci["r2-preview"].policies[0].permission_groups[0].id == "group-r2-item-read" &&
      length(cloudflare_account_token.ci["r2-preview"].policies[0].permission_groups) == 1
    )
    error_message = "Plan and apply may write state objects; a preview may only read them."
  }

  assert {
    condition     = alltrue([for token in cloudflare_account_token.ci : length(token.policies) == 1 && token.policies[0].effect == "allow" && token.expires_on == null])
    error_message = "Each token has one allow policy and no expiry."
  }
}

run "nineteen_secrets_in_the_right_environments" {
  command = apply

  assert {
    condition     = length(github_actions_environment_secret.ci) == 19
    error_message = "Nineteen environment secrets are managed."
  }

  assert {
    condition = sort([for secret in github_actions_environment_secret.ci : "${secret.environment}/${secret.secret_name}"]) == sort([
      "dns-plan/DNS_PLAN_CLOUDFLARE_READ_TOKEN", "dns-plan/DNS_PLAN_R2_ACCESS_KEY_ID", "dns-plan/DNS_PLAN_R2_SECRET_ACCESS_KEY",
      "dns-plan/R2_ACCOUNT_ID", "dns-plan/R2_STATE_BUCKET", "dns-plan/R2_STATE_KEY",
      "dns-apply/DNS_APPLY_CLOUDFLARE_READ_TOKEN", "dns-apply/DNS_APPLY_CLOUDFLARE_WRITE_TOKEN",
      "dns-apply/DNS_APPLY_R2_ACCESS_KEY_ID", "dns-apply/DNS_APPLY_R2_SECRET_ACCESS_KEY",
      "dns-apply/R2_ACCOUNT_ID", "dns-apply/R2_STATE_BUCKET", "dns-apply/R2_STATE_KEY",
      "dns-preview/DNS_PREVIEW_CLOUDFLARE_READ_TOKEN", "dns-preview/DNS_PREVIEW_R2_ACCESS_KEY_ID",
      "dns-preview/DNS_PREVIEW_R2_SECRET_ACCESS_KEY",
      "dns-preview/R2_ACCOUNT_ID", "dns-preview/R2_STATE_BUCKET", "dns-preview/R2_STATE_KEY",
    ])
    error_message = "The secret names and environments must match what the workflows read."
  }

  assert {
    condition     = alltrue([for secret in github_actions_environment_secret.ci : secret.repository == "cloudflare-dns"])
    error_message = "Every secret goes to the one named repository."
  }

  assert {
    condition = alltrue([
      for env in ["dns-plan", "dns-apply", "dns-preview"] :
      nonsensitive(github_actions_environment_secret.ci["${env}/DNS_${upper(trimprefix(env, "dns-"))}_CLOUDFLARE_READ_TOKEN"].value == cloudflare_account_token.ci["dns-read"].value)
    ])
    error_message = "Each environment's read secret must be the read token."
  }

  assert {
    condition     = nonsensitive(github_actions_environment_secret.ci["dns-apply/DNS_APPLY_CLOUDFLARE_WRITE_TOKEN"].value == cloudflare_account_token.ci["dns-write"].value)
    error_message = "Only the apply environment receives the write token, and it must be the write token."
  }

  assert {
    condition = alltrue([
      for env in ["plan", "apply", "preview"] : nonsensitive(
        github_actions_environment_secret.ci["dns-${env}/DNS_${upper(env)}_R2_ACCESS_KEY_ID"].value == cloudflare_account_token.ci["r2-${env}"].id &&
        github_actions_environment_secret.ci["dns-${env}/DNS_${upper(env)}_R2_SECRET_ACCESS_KEY"].value == sha256(cloudflare_account_token.ci["r2-${env}"].value)
      )
    ])
    error_message = "Each environment's storage key pair must be derived from its own storage token."
  }

  assert {
    condition = nonsensitive(
      github_actions_environment_secret.ci["dns-preview/R2_ACCOUNT_ID"].value == "0123456789abcdef0123456789abcdef" &&
      github_actions_environment_secret.ci["dns-preview/R2_STATE_BUCKET"].value == "example-dns-state" &&
      github_actions_environment_secret.ci["dns-preview/R2_STATE_KEY"].value == "dns/production.tfstate"
    )
    error_message = "The identifier secrets must carry the account, bucket and state key."
  }

  assert {
    condition     = output.rotation == "1"
    error_message = "The applied generation is exposed for the wrapper."
  }
}

run "another_generation_renames_every_token" {
  command = plan

  variables {
    rotation = "20261207"
  }

  assert {
    condition     = alltrue([for role, token in cloudflare_account_token.ci : token.name == "cloudflare-dns ${role} 20261207"])
    error_message = "A new generation must give every token a new name."
  }
}

run "malformed_inputs_are_rejected" {
  command = plan

  variables {
    account_id     = "not-an-account"
    write_zone_ids = []
    rotation       = "has spaces"
  }

  expect_failures = [var.account_id, var.write_zone_ids, var.rotation]
}
