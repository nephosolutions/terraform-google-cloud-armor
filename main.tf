/**
 * SPDX-FileCopyrightText: 2026 NephoSolutions srl
 * SPDX-License-Identifier: Apache-2.0
 *
 * Manages a global Google Cloud Armor security policy in a project: the policy with its advanced options and
 * Adaptive Protection settings, and every rule, including the default rule, as a separate
 * `google_compute_security_policy_rule` resource. Attaching the policy to a backend service is the caller's job.
 */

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
# The policy has no inline rules and uses the google provider only; auto_deploy_config (google-beta) is left out.
# Only the first comment block above goes into the README (terraform-docs header-from main.tf).

locals {
  # Rule names grouped by priority, for the uniqueness precondition of the policy.
  rule_names_by_priority = { for name, rule in local.rules : tostring(rule["priority"]) => name... }
  duplicate_priorities   = { for priority, names in local.rule_names_by_priority : priority => names if length(names) > 1 }
}

resource "google_compute_security_policy" "policy" {
  project     = var.project_id
  name        = var.name
  description = var.description
  type        = var.type
  labels      = var.labels

  dynamic "recaptcha_options_config" {
    for_each = var.recaptcha_redirect_site_key == null ? [] : [var.recaptcha_redirect_site_key]
    content {
      redirect_site_key = recaptcha_options_config.value
    }
  }

  # Advanced options are only supported in policies of type CLOUD_ARMOR; variables.tf rejects them for other types.
  dynamic "advanced_options_config" {
    for_each = var.type == "CLOUD_ARMOR" ? [var.type] : []
    content {
      json_parsing                 = var.json_parsing
      log_level                    = var.log_level
      user_ip_request_headers      = var.user_ip_request_headers
      request_body_inspection_size = upper(var.request_body_inspection_size)

      dynamic "json_custom_config" {
        for_each = length(var.json_custom_config_content_types) > 0 ? [var.json_custom_config_content_types] : []
        content {
          content_types = json_custom_config.value
        }
      }
    }
  }

  # Adaptive Protection is only supported in policies of type CLOUD_ARMOR; variables.tf rejects it for other types.
  dynamic "adaptive_protection_config" {
    for_each = var.type == "CLOUD_ARMOR" ? [var.type] : []
    content {
      layer_7_ddos_defense_config {
        enable          = var.layer_7_ddos_defense_enable
        rule_visibility = var.layer_7_ddos_defense_rule_visibility

        dynamic "threshold_configs" {
          for_each = var.layer_7_ddos_defense_threshold_configs
          content {
            name                                    = threshold_configs.value["name"]
            auto_deploy_confidence_threshold        = threshold_configs.value["auto_deploy_confidence_threshold"]
            auto_deploy_expiration_sec              = threshold_configs.value["auto_deploy_expiration_sec"]
            auto_deploy_impacted_baseline_threshold = threshold_configs.value["auto_deploy_impacted_baseline_threshold"]
            auto_deploy_load_threshold              = threshold_configs.value["auto_deploy_load_threshold"]
            detection_absolute_qps                  = threshold_configs.value["detection_absolute_qps"]
            detection_load_threshold                = threshold_configs.value["detection_load_threshold"]
            detection_relative_to_baseline_qps      = threshold_configs.value["detection_relative_to_baseline_qps"]

            dynamic "traffic_granularity_configs" {
              for_each = threshold_configs.value["traffic_granularity_configs"]
              content {
                type                     = traffic_granularity_configs.value["type"]
                value                    = traffic_granularity_configs.value["value"]
                enable_each_unique_value = traffic_granularity_configs.value["enable_each_unique_value"]
              }
            }
          }
        }
      }
    }
  }

  lifecycle {
    # Two rules at one priority would fail at apply, after other rules were already changed.
    precondition {
      condition = length(local.duplicate_priorities) == 0
      error_message = format(
        "Each rule needs its own priority, including the adaptive-protection-auto-deploy rule. Shared priorities: %s.",
        join("; ", [for priority, names in local.duplicate_priorities : format("%s (%s)", priority, join(", ", names))]),
      )
    }
  }
}
