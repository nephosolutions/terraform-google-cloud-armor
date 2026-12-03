# SPDX-FileCopyrightText: 2026 NephoSolutions srl
# SPDX-License-Identifier: Apache-2.0

/**
 * Copyright 2025 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

# Modified by NephoSolutions: derived from main.tf of GoogleCloudPlatform/terraform-google-cloud-armor v10.0.1.
# The rule kinds share one `rules` map with generated expressions per kind, and rules are separate
# google_compute_security_policy_rule resources instead of inline rule blocks, so a replaced rule is deleted before
# it is created again.

locals {
  # Public resource address of the module-generated auto-deploy rule; user rules can't use this key.
  adaptive_protection_auto_deploy_key = "adaptive-protection-auto-deploy"

  # The default rule always exists in a policy; its priority is fixed by the API.
  default_rule_priority = 2147483647

  # Opt-in rule IDs force sensitivity 0, as in Google's pre_configured_rules_expr.
  preconfigured_waf_expressions = {
    for name, rule in var.rules : name => (
      length(rule["preconfigured_waf"]["opt_in_rule_ids"]) > 0
      ? format(
        "evaluatePreconfiguredWaf('%s', {'sensitivity': 0, 'opt_in_rule_ids': [%s]})",
        rule["preconfigured_waf"]["rule_set"],
        join(",", formatlist("'%s'", rule["preconfigured_waf"]["opt_in_rule_ids"])),
      )
      : length(rule["preconfigured_waf"]["opt_out_rule_ids"]) > 0
      ? format(
        "evaluatePreconfiguredWaf('%s', {'sensitivity': %d, 'opt_out_rule_ids': [%s]})",
        rule["preconfigured_waf"]["rule_set"],
        rule["preconfigured_waf"]["sensitivity"],
        join(",", formatlist("'%s'", rule["preconfigured_waf"]["opt_out_rule_ids"])),
      )
      : format(
        "evaluatePreconfiguredWaf('%s', {'sensitivity': %d})",
        rule["preconfigured_waf"]["rule_set"],
        rule["preconfigured_waf"]["sensitivity"],
      )
    ) if rule["preconfigured_waf"] != null
  }

  threat_intelligence_expressions = {
    for name, rule in var.rules : name => (
      length(rule["threat_intelligence"]["exclude_ip"]) > 0
      ? format(
        "evaluateThreatIntelligence('%s', [%s])",
        rule["threat_intelligence"]["feed"],
        join(", ", formatlist("'%s'", rule["threat_intelligence"]["exclude_ip"])),
      )
      : format("evaluateThreatIntelligence('%s')", rule["threat_intelligence"]["feed"])
    ) if rule["threat_intelligence"] != null
  }

  expressions = merge(
    { for name, rule in var.rules : name => rule["expression"] if rule["expression"] != null },
    local.preconfigured_waf_expressions,
    local.threat_intelligence_expressions,
  )

  # One schema for every rule resource: the user rules plus the optional auto-deploy rule.
  rules = merge(
    {
      for name, rule in var.rules : name => {
        action         = rule["action"]
        description    = rule["description"]
        expression     = lookup(local.expressions, name, null)
        header_action  = rule["header_action"]
        preview        = rule["preview"]
        priority       = rule["priority"]
        rate_limit     = rule["rate_limit"]
        recaptcha      = rule["recaptcha"]
        redirect       = rule["redirect"]
        src_ip_ranges  = rule["src_ip_ranges"]
        waf_exclusions = rule["waf_exclusions"]
      }
    },
    var.adaptive_protection_auto_deploy.enable ? {
      (local.adaptive_protection_auto_deploy_key) = {
        action         = var.adaptive_protection_auto_deploy.action
        description    = var.adaptive_protection_auto_deploy.description
        expression     = "evaluateAdaptiveProtectionAutoDeploy()"
        header_action  = []
        preview        = var.adaptive_protection_auto_deploy.preview
        priority       = var.adaptive_protection_auto_deploy.priority
        rate_limit     = var.adaptive_protection_auto_deploy.rate_limit
        recaptcha      = null
        redirect       = var.adaptive_protection_auto_deploy.redirect
        src_ip_ranges  = null
        waf_exclusions = []
      }
    } : {},
  )
}

resource "google_compute_security_policy_rule" "rule" {
  for_each = local.rules

  project         = var.project_id
  security_policy = google_compute_security_policy.policy.name
  priority        = each.value["priority"]
  action          = each.value["action"]
  description     = each.value["description"]
  preview         = each.value["preview"]

  lifecycle {
    # Replacing the policy for a new type deletes its rules; name and project changes replace them anyway.
    replace_triggered_by = [google_compute_security_policy.policy.type]
  }

  match {
    versioned_expr = each.value["src_ip_ranges"] == null ? null : "SRC_IPS_V1"

    dynamic "config" {
      for_each = each.value["src_ip_ranges"] == null ? [] : [each.value["src_ip_ranges"]]
      content {
        src_ip_ranges = config.value
      }
    }

    dynamic "expr" {
      for_each = each.value["expression"] == null ? [] : [each.value["expression"]]
      content {
        expression = expr.value
      }
    }

    dynamic "expr_options" {
      for_each = each.value["recaptcha"] == null ? [] : [each.value["recaptcha"]]
      content {
        recaptcha_options {
          action_token_site_keys  = expr_options.value["action_token_site_keys"]
          session_token_site_keys = expr_options.value["session_token_site_keys"]
        }
      }
    }
  }

  dynamic "header_action" {
    for_each = length(each.value["header_action"]) > 0 ? [each.value["header_action"]] : []
    content {
      dynamic "request_headers_to_adds" {
        for_each = header_action.value
        content {
          header_name  = request_headers_to_adds.value["name"]
          header_value = request_headers_to_adds.value["value"]
        }
      }
    }
  }

  dynamic "redirect_options" {
    for_each = each.value["redirect"] == null ? [] : [each.value["redirect"]]
    content {
      type   = redirect_options.value["type"]
      target = redirect_options.value["target"]
    }
  }

  dynamic "rate_limit_options" {
    for_each = each.value["rate_limit"] == null ? [] : [each.value["rate_limit"]]
    content {
      conform_action   = "allow"
      exceed_action    = rate_limit_options.value["exceed_action"]
      ban_duration_sec = rate_limit_options.value["ban_duration_sec"]
      # With enforce_on_key_configs, enforce_on_key is sent empty, as in Google's module.
      enforce_on_key      = length(rate_limit_options.value["enforce_on_key_configs"]) > 0 ? "" : rate_limit_options.value["enforce_on_key"]
      enforce_on_key_name = length(rate_limit_options.value["enforce_on_key_configs"]) > 0 ? null : rate_limit_options.value["enforce_on_key_name"]

      rate_limit_threshold {
        count        = rate_limit_options.value["rate_limit_http_request_count"]
        interval_sec = rate_limit_options.value["rate_limit_http_request_interval_sec"]
      }

      dynamic "ban_threshold" {
        for_each = rate_limit_options.value["ban_http_request_count"] == null ? [] : [rate_limit_options.value]
        content {
          count        = ban_threshold.value["ban_http_request_count"]
          interval_sec = ban_threshold.value["ban_http_request_interval_sec"]
        }
      }

      dynamic "enforce_on_key_configs" {
        for_each = rate_limit_options.value["enforce_on_key_configs"]
        content {
          enforce_on_key_type = enforce_on_key_configs.value["enforce_on_key_type"]
          enforce_on_key_name = enforce_on_key_configs.value["enforce_on_key_name"]
        }
      }

      dynamic "exceed_redirect_options" {
        for_each = rate_limit_options.value["exceed_redirect_options"] == null ? [] : [rate_limit_options.value["exceed_redirect_options"]]
        content {
          type   = exceed_redirect_options.value["type"]
          target = exceed_redirect_options.value["target"]
        }
      }
    }
  }

  dynamic "preconfigured_waf_config" {
    for_each = length(each.value["waf_exclusions"]) > 0 ? [each.value["waf_exclusions"]] : []
    content {
      dynamic "exclusion" {
        for_each = preconfigured_waf_config.value
        content {
          target_rule_set = exclusion.value["target_rule_set"]
          target_rule_ids = exclusion.value["target_rule_ids"]

          dynamic "request_header" {
            for_each = exclusion.value["request_header"]
            content {
              operator = request_header.value["operator"]
              value    = request_header.value["operator"] == "EQUALS_ANY" ? null : request_header.value["value"]
            }
          }

          dynamic "request_cookie" {
            for_each = exclusion.value["request_cookie"]
            content {
              operator = request_cookie.value["operator"]
              value    = request_cookie.value["operator"] == "EQUALS_ANY" ? null : request_cookie.value["value"]
            }
          }

          dynamic "request_uri" {
            for_each = exclusion.value["request_uri"]
            content {
              operator = request_uri.value["operator"]
              value    = request_uri.value["operator"] == "EQUALS_ANY" ? null : request_uri.value["value"]
            }
          }

          dynamic "request_query_param" {
            for_each = exclusion.value["request_query_param"]
            content {
              operator = request_query_param.value["operator"]
              value    = request_query_param.value["operator"] == "EQUALS_ANY" ? null : request_query_param.value["value"]
            }
          }
        }
      }
    }
  }
}

# Every policy has a rule at the lowest priority. The provider turns its create into an update and skips the delete.
resource "google_compute_security_policy_rule" "default_rule" {
  project         = var.project_id
  security_policy = google_compute_security_policy.policy.name
  priority        = local.default_rule_priority
  action          = var.default_rule_action
  description     = var.default_rule_description

  lifecycle {
    replace_triggered_by = [google_compute_security_policy.policy.type]
  }

  match {
    versioned_expr = "SRC_IPS_V1"

    config {
      src_ip_ranges = ["*"]
    }
  }
}
