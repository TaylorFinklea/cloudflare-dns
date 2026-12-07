# A permission-group name that matches nothing, or more than one group, must stop the plan.

mock_provider "cloudflare" {}
mock_provider "github" {}

variables {
  account_id     = "0123456789abcdef0123456789abcdef"
  write_zone_ids = ["c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"]
  state_bucket   = "example-dns-state"
  state_key      = "dns/production.tfstate"
  repository     = "cloudflare-dns"
  rotation       = "1"
}

run "duplicate_group_name_is_refused" {
  command = plan

  override_data {
    target = data.cloudflare_account_api_token_permission_groups_list.all
    values = {
      result = [
        { id = "group-zone-read", name = "Zone Read", category = "", is_selectable = true, scopes = [] },
        { id = "group-dns-read", name = "DNS Read", category = "", is_selectable = true, scopes = [] },
        { id = "group-dns-write", name = "DNS Write", category = "", is_selectable = true, scopes = [] },
        { id = "group-dns-write-twin", name = "DNS Write", category = "", is_selectable = true, scopes = [] },
        { id = "group-r2-item-read", name = "Workers R2 Storage Bucket Item Read", category = "", is_selectable = true, scopes = [] },
        { id = "group-r2-item-write", name = "Workers R2 Storage Bucket Item Write", category = "", is_selectable = true, scopes = [] },
      ]
    }
  }

  expect_failures = [cloudflare_account_token.ci]
}

run "missing_group_is_refused" {
  command = plan

  override_data {
    target = data.cloudflare_account_api_token_permission_groups_list.all
    values = {
      result = [
        { id = "group-zone-read", name = "Zone Read", category = "", is_selectable = true, scopes = [] },
        { id = "group-dns-read", name = "DNS Read", category = "", is_selectable = true, scopes = [] },
        { id = "group-dns-write", name = "DNS Write", category = "", is_selectable = true, scopes = [] },
        { id = "group-r2-item-read", name = "Workers R2 Storage Bucket Item Read", category = "", is_selectable = true, scopes = [] },
      ]
    }
  }

  expect_failures = [cloudflare_account_token.ci]
}
