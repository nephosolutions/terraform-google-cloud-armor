# SPDX-FileCopyrightText: 2026 NephoSolutions srl
# SPDX-License-Identifier: Apache-2.0

# Rule addresses, generated expressions and nested blocks, planned against a mocked provider.

mock_provider "google" {}

variables {
  project_id = "prj-test"
  name       = "policy-test"
}

run "no_rules" {
  command = plan

  assert {
    condition     = length(google_compute_security_policy_rule.rule) == 0
    error_message = "Without rules, the module must plan no rule resources."
  }

  assert {
    condition     = google_compute_security_policy_rule.default_rule.priority == 2147483647
    error_message = "The default rule must sit at priority 2147483647."
  }

  assert {
    condition     = google_compute_security_policy_rule.default_rule.action == "allow"
    error_message = "default_rule_action must default to allow."
  }

  assert {
    condition     = toset(google_compute_security_policy_rule.default_rule.match[0].config[0].src_ip_ranges) == toset(["*"])
    error_message = "The default rule must match all source IPs."
  }
}

run "default_rule" {
  command = plan

  variables {
    default_rule_action      = "deny(404)"
    default_rule_description = "Deny everything else"
  }

  assert {
    condition     = google_compute_security_policy_rule.default_rule.action == "deny(404)"
    error_message = "default_rule_action must set the default rule's action."
  }

  assert {
    condition     = google_compute_security_policy_rule.default_rule.description == "Deny everything else"
    error_message = "default_rule_description must set the default rule's description."
  }
}

run "one_rule_per_kind" {
  command = plan

  variables {
    rules = {
      allow-office = {
        priority      = 100
        action        = "allow"
        src_ip_ranges = ["192.0.2.0/24", "198.51.100.7/32"]
      }
      sqli = {
        priority          = 200
        action            = "deny(403)"
        preconfigured_waf = { rule_set = "sqli-v33-stable", sensitivity = 2 }
      }
      xss-opt-out = {
        priority          = 210
        action            = "deny(403)"
        preconfigured_waf = { rule_set = "xss-v33-stable", opt_out_rule_ids = ["owasp-crs-v030301-id941180-xss", "owasp-crs-v030301-id941340-xss"] }
      }
      lfi-opt-in = {
        priority          = 220
        action            = "deny(403)"
        preconfigured_waf = { rule_set = "lfi-v33-stable", sensitivity = 3, opt_in_rule_ids = ["owasp-crs-v030301-id930100-lfi"] }
      }
      malicious-ips = {
        priority            = 300
        action              = "deny(403)"
        threat_intelligence = { feed = "iplist-known-malicious-ips" }
      }
      tor-exit-nodes = {
        priority            = 310
        action              = "deny(403)"
        threat_intelligence = { feed = "iplist-tor-exit-nodes", exclude_ip = ["192.0.2.10", "192.0.2.11"] }
      }
      block-country = {
        priority    = 400
        action      = "deny(502)"
        description = "Block a region"
        preview     = true
        expression  = "origin.region_code == 'AQ'"
      }
    }
  }

  assert {
    condition     = join(",", keys(google_compute_security_policy_rule.rule)) == "allow-office,block-country,lfi-opt-in,malicious-ips,sqli,tor-exit-nodes,xss-opt-out"
    error_message = "Rule addresses must be keyed by rule name."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["allow-office"].match[0].versioned_expr == "SRC_IPS_V1"
    error_message = "src_ip_ranges rules must use SRC_IPS_V1."
  }

  assert {
    condition     = toset(google_compute_security_policy_rule.rule["allow-office"].match[0].config[0].src_ip_ranges) == toset(["192.0.2.0/24", "198.51.100.7/32"])
    error_message = "src_ip_ranges must be passed to match.config."
  }

  assert {
    condition     = length(google_compute_security_policy_rule.rule["allow-office"].match[0].expr) == 0
    error_message = "src_ip_ranges rules must not have an expression."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["sqli"].match[0].expr[0].expression == "evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 2})"
    error_message = "Unexpected preconfigured WAF expression: ${google_compute_security_policy_rule.rule["sqli"].match[0].expr[0].expression}"
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["xss-opt-out"].match[0].expr[0].expression == "evaluatePreconfiguredWaf('xss-v33-stable', {'sensitivity': 4, 'opt_out_rule_ids': ['owasp-crs-v030301-id941180-xss','owasp-crs-v030301-id941340-xss']})"
    error_message = "Unexpected opt-out expression: ${google_compute_security_policy_rule.rule["xss-opt-out"].match[0].expr[0].expression}"
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["lfi-opt-in"].match[0].expr[0].expression == "evaluatePreconfiguredWaf('lfi-v33-stable', {'sensitivity': 0, 'opt_in_rule_ids': ['owasp-crs-v030301-id930100-lfi']})"
    error_message = "Opt-in rule IDs must force sensitivity 0: ${google_compute_security_policy_rule.rule["lfi-opt-in"].match[0].expr[0].expression}"
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["malicious-ips"].match[0].expr[0].expression == "evaluateThreatIntelligence('iplist-known-malicious-ips')"
    error_message = "Unexpected threat intelligence expression: ${google_compute_security_policy_rule.rule["malicious-ips"].match[0].expr[0].expression}"
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["tor-exit-nodes"].match[0].expr[0].expression == "evaluateThreatIntelligence('iplist-tor-exit-nodes', ['192.0.2.10', '192.0.2.11'])"
    error_message = "Unexpected threat intelligence expression with exclude_ip: ${google_compute_security_policy_rule.rule["tor-exit-nodes"].match[0].expr[0].expression}"
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["block-country"].match[0].expr[0].expression == "origin.region_code == 'AQ'"
    error_message = "Raw CEL expressions must be passed unchanged."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["block-country"].match[0].versioned_expr == null
    error_message = "Expression rules must not set versioned_expr."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["block-country"].preview && google_compute_security_policy_rule.rule["block-country"].description == "Block a region"
    error_message = "preview and description must be passed to the rule."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["sqli"].priority == 200 && google_compute_security_policy_rule.rule["sqli"].action == "deny(403)"
    error_message = "priority and action must be passed to the rule."
  }
}

run "rule_options" {
  command = plan

  variables {
    recaptcha_redirect_site_key = "redirect-site-key"
    rules = {
      throttle-by-ip = {
        priority   = 100
        action     = "throttle"
        expression = "true"
        rate_limit = {
          exceed_action                        = "deny(429)"
          rate_limit_http_request_count        = 100
          rate_limit_http_request_interval_sec = 60
          enforce_on_key                       = "IP"
        }
      }
      ban-by-key-configs = {
        priority   = 110
        action     = "rate_based_ban"
        expression = "true"
        rate_limit = {
          exceed_action                        = "redirect"
          rate_limit_http_request_count        = 10
          rate_limit_http_request_interval_sec = 60
          ban_duration_sec                     = 600
          ban_http_request_count               = 1000
          ban_http_request_interval_sec        = 600
          enforce_on_key_configs = [
            { enforce_on_key_type = "HTTP_HEADER", enforce_on_key_name = "x-client-id" },
            { enforce_on_key_type = "REGION_CODE" },
          ]
          exceed_redirect_options = { type = "EXTERNAL_302", target = "https://example.com/slow-down" }
        }
      }
      redirect-to-captcha = {
        priority   = 120
        action     = "redirect"
        expression = "request.path.startsWith('/login')"
        redirect   = { type = "GOOGLE_RECAPTCHA" }
        recaptcha  = { session_token_site_keys = ["session-site-key"] }
      }
      add-header = {
        priority      = 130
        action        = "allow"
        src_ip_ranges = ["203.0.113.0/24"]
        header_action = [{ name = "x-office", value = "true" }]
      }
      sqli-with-exclusions = {
        priority          = 140
        action            = "deny(403)"
        preconfigured_waf = { rule_set = "sqli-v33-stable" }
        waf_exclusions = [{
          target_rule_set = "sqli-v33-stable"
          target_rule_ids = ["owasp-crs-v030301-id942200-sqli"]
          request_cookie  = [{ operator = "EQUALS_ANY", value = "ignored" }]
          request_header  = [{ operator = "STARTS_WITH", value = "x-internal" }]
        }]
      }
    }
  }

  assert {
    condition     = google_compute_security_policy.policy.recaptcha_options_config[0].redirect_site_key == "redirect-site-key"
    error_message = "recaptcha_redirect_site_key must be set on the policy."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["throttle-by-ip"].rate_limit_options[0].enforce_on_key == "IP"
    error_message = "enforce_on_key must be passed through without enforce_on_key_configs."
  }

  assert {
    condition     = length(google_compute_security_policy_rule.rule["throttle-by-ip"].rate_limit_options[0].ban_threshold) == 0
    error_message = "throttle rules must not have a ban threshold."
  }

  assert {
    condition     = length(google_compute_security_policy_rule.rule["throttle-by-ip"].rate_limit_options[0].exceed_redirect_options) == 0
    error_message = "exceed_redirect_options must only be set for a redirect exceed action."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["ban-by-key-configs"].rate_limit_options[0].enforce_on_key == ""
    error_message = "enforce_on_key must be empty when enforce_on_key_configs is set."
  }

  assert {
    condition     = length(google_compute_security_policy_rule.rule["ban-by-key-configs"].rate_limit_options[0].enforce_on_key_configs) == 2
    error_message = "enforce_on_key_configs must be passed through."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["ban-by-key-configs"].rate_limit_options[0].ban_threshold[0].count == 1000
    error_message = "ban_http_request_count must set the ban threshold."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["ban-by-key-configs"].rate_limit_options[0].exceed_redirect_options[0].target == "https://example.com/slow-down"
    error_message = "exceed_redirect_options must be set for a redirect exceed action."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["redirect-to-captcha"].redirect_options[0].type == "GOOGLE_RECAPTCHA"
    error_message = "redirect must set redirect_options."
  }

  assert {
    condition     = toset(google_compute_security_policy_rule.rule["redirect-to-captcha"].match[0].expr_options[0].recaptcha_options[0].session_token_site_keys) == toset(["session-site-key"])
    error_message = "recaptcha must set match.expr_options."
  }

  assert {
    condition     = length(google_compute_security_policy_rule.rule["add-header"].match[0].expr_options) == 0
    error_message = "Rules without recaptcha must not set match.expr_options."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["add-header"].header_action[0].request_headers_to_adds[0].header_name == "x-office"
    error_message = "header_action must set request_headers_to_adds."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["sqli-with-exclusions"].preconfigured_waf_config[0].exclusion[0].request_cookie[0].value == null
    error_message = "EQUALS_ANY exclusions must not send a value."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["sqli-with-exclusions"].preconfigured_waf_config[0].exclusion[0].request_header[0].value == "x-internal"
    error_message = "Exclusion values must be passed through."
  }

  assert {
    condition     = length(google_compute_security_policy_rule.rule["add-header"].preconfigured_waf_config) == 0
    error_message = "Rules without waf_exclusions must not set preconfigured_waf_config."
  }
}

run "adaptive_protection_auto_deploy" {
  command = plan

  variables {
    layer_7_ddos_defense_enable = true
    adaptive_protection_auto_deploy = {
      enable   = true
      priority = 50
      action   = "deny(403)"
    }
    rules = {
      allow-office = {
        priority      = 100
        action        = "allow"
        src_ip_ranges = ["192.0.2.0/24"]
      }
    }
  }

  assert {
    condition     = join(",", keys(google_compute_security_policy_rule.rule)) == "adaptive-protection-auto-deploy,allow-office"
    error_message = "The auto-deploy rule must be planned under the reserved key."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["adaptive-protection-auto-deploy"].match[0].expr[0].expression == "evaluateAdaptiveProtectionAutoDeploy()"
    error_message = "The auto-deploy rule must use evaluateAdaptiveProtectionAutoDeploy()."
  }

  assert {
    condition     = google_compute_security_policy_rule.rule["adaptive-protection-auto-deploy"].priority == 50
    error_message = "The auto-deploy rule must use its configured priority."
  }

  assert {
    condition     = google_compute_security_policy.policy.adaptive_protection_config[0].layer_7_ddos_defense_config[0].enable
    error_message = "layer_7_ddos_defense_enable must enable Adaptive Protection."
  }
}
