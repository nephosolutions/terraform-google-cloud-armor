# SPDX-FileCopyrightText: 2026 NephoSolutions srl
# SPDX-License-Identifier: Apache-2.0

# Policy settings and their gating by policy type, planned against a mocked provider.

mock_provider "google" {}

variables {
  project_id = "prj-test"
  name       = "policy-test"
}

run "defaults" {
  command = plan

  assert {
    condition     = google_compute_security_policy.policy.type == "CLOUD_ARMOR"
    error_message = "type must default to CLOUD_ARMOR."
  }

  assert {
    condition     = google_compute_security_policy.policy.advanced_options_config[0].json_parsing == "DISABLED" && google_compute_security_policy.policy.advanced_options_config[0].log_level == "NORMAL"
    error_message = "CLOUD_ARMOR policies must get the advanced options with their defaults."
  }

  assert {
    condition     = google_compute_security_policy.policy.adaptive_protection_config[0].layer_7_ddos_defense_config[0].enable == false
    error_message = "Adaptive Protection must be disabled by default."
  }

  assert {
    condition     = google_compute_security_policy.policy.advanced_options_config[0].request_body_inspection_size == "8KB"
    error_message = "request_body_inspection_size must default to the API's 8KB, so going back to the default resets it."
  }

  assert {
    condition     = length(google_compute_security_policy.policy.recaptcha_options_config) == 0
    error_message = "recaptcha_options_config must be omitted without a site key."
  }
}

run "advanced_options" {
  command = plan

  variables {
    description                      = "Backend policy"
    labels                           = { team = "platform" }
    json_parsing                     = "STANDARD"
    json_custom_config_content_types = ["application/vnd.api+json"]
    log_level                        = "VERBOSE"
    user_ip_request_headers          = ["True-Client-IP"]
    request_body_inspection_size     = "16kb"
  }

  assert {
    condition     = google_compute_security_policy.policy.advanced_options_config[0].request_body_inspection_size == "16KB"
    error_message = "request_body_inspection_size must be upper-cased."
  }

  assert {
    condition     = toset(google_compute_security_policy.policy.advanced_options_config[0].json_custom_config[0].content_types) == toset(["application/vnd.api+json"])
    error_message = "json_custom_config_content_types must set json_custom_config."
  }

  assert {
    condition     = google_compute_security_policy.policy.labels["team"] == "platform"
    error_message = "labels must be set on the policy."
  }
}

run "threshold_configs" {
  command = plan

  variables {
    layer_7_ddos_defense_enable          = true
    layer_7_ddos_defense_rule_visibility = "PREMIUM"
    layer_7_ddos_defense_threshold_configs = [{
      name                       = "api"
      auto_deploy_load_threshold = 0.7
      traffic_granularity_configs = [
        { type = "HTTP_PATH", value = "/api" },
      ]
    }]
  }

  assert {
    condition     = google_compute_security_policy.policy.adaptive_protection_config[0].layer_7_ddos_defense_config[0].threshold_configs[0].name == "api"
    error_message = "threshold_configs must be passed to the policy."
  }

  assert {
    condition     = google_compute_security_policy.policy.adaptive_protection_config[0].layer_7_ddos_defense_config[0].rule_visibility == "PREMIUM"
    error_message = "layer_7_ddos_defense_rule_visibility must be passed to the policy."
  }
}

run "edge_policy" {
  command = plan

  variables {
    type = "CLOUD_ARMOR_EDGE"
    rules = {
      allow-office = {
        priority      = 100
        action        = "allow"
        src_ip_ranges = ["192.0.2.0/24"]
      }
      block-country = {
        priority   = 200
        action     = "deny(403)"
        expression = "origin.region_code == 'AQ'"
      }
    }
  }

  assert {
    condition     = length(google_compute_security_policy.policy.advanced_options_config) == 0
    error_message = "Edge policies must not get advanced options."
  }

  assert {
    condition     = length(google_compute_security_policy.policy.adaptive_protection_config) == 0
    error_message = "Edge policies must not get Adaptive Protection."
  }

  assert {
    condition     = length(google_compute_security_policy_rule.rule) == 2
    error_message = "Edge policies must accept src_ip_ranges and expression rules."
  }
}

run "internal_service_policy" {
  command = plan

  variables {
    type = "CLOUD_ARMOR_INTERNAL_SERVICE"
  }

  assert {
    condition     = length(google_compute_security_policy.policy.advanced_options_config) == 0 && length(google_compute_security_policy.policy.adaptive_protection_config) == 0
    error_message = "Internal service policies must get neither advanced options nor Adaptive Protection."
  }
}
