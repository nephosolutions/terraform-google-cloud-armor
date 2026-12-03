# SPDX-FileCopyrightText: 2026 NephoSolutions srl
# SPDX-License-Identifier: Apache-2.0

# Inputs the module must reject at plan time.

mock_provider "google" {}

variables {
  project_id = "prj-test"
  name       = "policy-test"
}

run "rule_without_kind" {
  command = plan

  variables {
    rules = {
      nothing = { priority = 100, action = "allow" }
    }
  }

  expect_failures = [var.rules]
}

run "rule_with_two_kinds" {
  command = plan

  variables {
    rules = {
      both = { priority = 100, action = "allow", src_ip_ranges = ["192.0.2.0/24"], expression = "true" }
    }
  }

  expect_failures = [var.rules]
}

run "invalid_type" {
  command = plan

  variables {
    type = "CLOUD_ARMOR_NETWORK"
  }

  expect_failures = [var.type]
}

run "invalid_rule_action" {
  command = plan

  variables {
    rules = {
      teapot = { priority = 100, action = "deny(418)", expression = "true" }
    }
  }

  expect_failures = [var.rules]
}

run "invalid_default_rule_action" {
  command = plan

  variables {
    default_rule_action = "throttle"
  }

  expect_failures = [var.default_rule_action]
}

run "reserved_rule_name" {
  command = plan

  variables {
    rules = {
      adaptive-protection-auto-deploy = { priority = 100, action = "allow", expression = "true" }
    }
  }

  expect_failures = [var.rules]
}

run "rule_at_default_priority" {
  command = plan

  variables {
    rules = {
      catch-all = { priority = 2147483647, action = "deny(403)", src_ip_ranges = ["*"] }
    }
  }

  expect_failures = [var.rules]
}

run "duplicate_priorities" {
  command = plan

  variables {
    rules = {
      first  = { priority = 100, action = "allow", src_ip_ranges = ["192.0.2.0/24"] }
      second = { priority = 100, action = "deny(403)", expression = "true" }
    }
  }

  expect_failures = [google_compute_security_policy.policy]
}

run "auto_deploy_priority_collides_with_rule" {
  command = plan

  variables {
    layer_7_ddos_defense_enable     = true
    adaptive_protection_auto_deploy = { enable = true, priority = 100, action = "deny(403)" }
    rules = {
      allow-office = { priority = 100, action = "allow", src_ip_ranges = ["192.0.2.0/24"] }
    }
  }

  expect_failures = [google_compute_security_policy.policy]
}

run "auto_deploy_without_layer_7_ddos_defense" {
  command = plan

  variables {
    adaptive_protection_auto_deploy = { enable = true, priority = 100, action = "deny(403)" }
  }

  expect_failures = [var.adaptive_protection_auto_deploy]
}

run "auto_deploy_with_invalid_action" {
  command = plan

  variables {
    layer_7_ddos_defense_enable     = true
    adaptive_protection_auto_deploy = { enable = true, priority = 100, action = "deny(418)" }
  }

  expect_failures = [var.adaptive_protection_auto_deploy]
}

run "throttle_without_rate_limit" {
  command = plan

  variables {
    rules = {
      throttle = { priority = 100, action = "throttle", expression = "true" }
    }
  }

  expect_failures = [var.rules]
}

run "enforce_on_key_and_configs" {
  command = plan

  variables {
    rules = {
      throttle = {
        priority   = 100
        action     = "throttle"
        expression = "true"
        rate_limit = {
          exceed_action                        = "deny(429)"
          rate_limit_http_request_count        = 100
          rate_limit_http_request_interval_sec = 60
          enforce_on_key                       = "IP"
          enforce_on_key_configs               = [{ enforce_on_key_type = "REGION_CODE" }]
        }
      }
    }
  }

  expect_failures = [var.rules]
}

run "exceed_redirect_options_without_redirect" {
  command = plan

  variables {
    rules = {
      throttle = {
        priority   = 100
        action     = "throttle"
        expression = "true"
        rate_limit = {
          exceed_action                        = "deny(429)"
          rate_limit_http_request_count        = 100
          rate_limit_http_request_interval_sec = 60
          exceed_redirect_options              = { type = "EXTERNAL_302", target = "https://example.com" }
        }
      }
    }
  }

  expect_failures = [var.rules]
}

run "redirect_exceed_action_without_options" {
  command = plan

  variables {
    rules = {
      throttle = {
        priority   = 100
        action     = "throttle"
        expression = "true"
        rate_limit = {
          exceed_action                        = "redirect"
          rate_limit_http_request_count        = 100
          rate_limit_http_request_interval_sec = 60
        }
      }
    }
  }

  expect_failures = [var.rules]
}

run "waf_opt_in_and_opt_out" {
  command = plan

  variables {
    rules = {
      sqli = {
        priority          = 100
        action            = "deny(403)"
        preconfigured_waf = { rule_set = "sqli-v33-stable", opt_in_rule_ids = ["a"], opt_out_rule_ids = ["b"] }
      }
    }
  }

  expect_failures = [var.rules]
}

run "edge_with_preconfigured_waf" {
  command = plan

  variables {
    type = "CLOUD_ARMOR_EDGE"
    rules = {
      sqli = { priority = 100, action = "deny(403)", preconfigured_waf = { rule_set = "sqli-v33-stable" } }
    }
  }

  expect_failures = [var.rules]
}

run "edge_with_advanced_options" {
  command = plan

  variables {
    type         = "CLOUD_ARMOR_EDGE"
    json_parsing = "STANDARD"
  }

  expect_failures = [var.json_parsing]
}

run "edge_with_adaptive_protection" {
  command = plan

  variables {
    type                        = "CLOUD_ARMOR_EDGE"
    layer_7_ddos_defense_enable = true
  }

  expect_failures = [var.layer_7_ddos_defense_enable]
}

run "internal_service_with_header_action" {
  command = plan

  variables {
    type = "CLOUD_ARMOR_INTERNAL_SERVICE"
    rules = {
      add-header = {
        priority      = 100
        action        = "allow"
        src_ip_ranges = ["192.0.2.0/24"]
        header_action = [{ name = "x-office", value = "true" }]
      }
    }
  }

  expect_failures = [var.rules]
}

run "internal_service_with_request_body_inspection_size" {
  command = plan

  variables {
    type                         = "CLOUD_ARMOR_INTERNAL_SERVICE"
    request_body_inspection_size = "16KB"
  }

  expect_failures = [var.request_body_inspection_size]
}

run "edge_with_exceed_redirect" {
  command = plan

  variables {
    type = "CLOUD_ARMOR_EDGE"
    rules = {
      throttle = {
        priority   = 100
        action     = "throttle"
        expression = "true"
        rate_limit = {
          exceed_action                        = "redirect"
          rate_limit_http_request_count        = 100
          rate_limit_http_request_interval_sec = 60
          exceed_redirect_options              = { type = "EXTERNAL_302", target = "https://example.com" }
        }
      }
    }
  }

  expect_failures = [var.rules]
}

run "empty_src_ip_ranges" {
  command = plan

  variables {
    rules = {
      nobody = { priority = 100, action = "allow", src_ip_ranges = [] }
    }
  }

  expect_failures = [var.rules]
}

run "fractional_priority" {
  command = plan

  variables {
    rules = {
      half = { priority = 100.5, action = "allow", expression = "true" }
    }
  }

  expect_failures = [var.rules]
}

run "fractional_sensitivity" {
  command = plan

  variables {
    rules = {
      sqli = { priority = 100, action = "deny(403)", preconfigured_waf = { rule_set = "sqli-v33-stable", sensitivity = 2.5 } }
    }
  }

  expect_failures = [var.rules]
}

run "auto_deploy_fractional_priority" {
  command = plan

  variables {
    layer_7_ddos_defense_enable     = true
    adaptive_protection_auto_deploy = { enable = true, priority = 100.5, action = "deny(403)" }
  }

  expect_failures = [var.adaptive_protection_auto_deploy]
}

run "auto_deploy_exceed_redirect_without_target" {
  command = plan

  variables {
    layer_7_ddos_defense_enable = true
    adaptive_protection_auto_deploy = {
      enable   = true
      priority = 100
      action   = "throttle"
      rate_limit = {
        exceed_action                        = "redirect"
        rate_limit_http_request_count        = 100
        rate_limit_http_request_interval_sec = 60
        exceed_redirect_options              = { type = "EXTERNAL_302" }
      }
    }
  }

  expect_failures = [var.adaptive_protection_auto_deploy]
}

run "sensitivity_zero_without_opt_in" {
  command = plan

  variables {
    rules = {
      sqli = { priority = 100, action = "deny(403)", preconfigured_waf = { rule_set = "sqli-v33-stable", sensitivity = 0 } }
    }
  }

  expect_failures = [var.rules]
}

run "enforce_on_key_name_and_configs" {
  command = plan

  variables {
    rules = {
      throttle = {
        priority   = 100
        action     = "throttle"
        expression = "true"
        rate_limit = {
          exceed_action                        = "deny(429)"
          rate_limit_http_request_count        = 100
          rate_limit_http_request_interval_sec = 60
          enforce_on_key_name                  = "x-api-key"
          enforce_on_key_configs               = [{ enforce_on_key_type = "REGION_CODE" }]
        }
      }
    }
  }

  expect_failures = [var.rules]
}

run "auto_deploy_enforce_on_key_name_and_configs" {
  command = plan

  variables {
    layer_7_ddos_defense_enable = true
    adaptive_protection_auto_deploy = {
      enable   = true
      priority = 100
      action   = "throttle"
      rate_limit = {
        exceed_action                        = "deny(429)"
        rate_limit_http_request_count        = 100
        rate_limit_http_request_interval_sec = 60
        enforce_on_key_name                  = "x-api-key"
        enforce_on_key_configs               = [{ enforce_on_key_type = "REGION_CODE" }]
      }
    }
  }

  expect_failures = [var.adaptive_protection_auto_deploy]
}

run "rule_with_null_action" {
  command = plan

  variables {
    rules = {
      nothing = { priority = 100, action = null, expression = "true" }
    }
  }

  expect_failures = [var.rules]
}
