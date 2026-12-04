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

# Modified by NephoSolutions: derived from variables.tf of GoogleCloudPlatform/terraform-google-cloud-armor v10.0.1.
# The rule variables are merged into one `rules` map, and options that a policy type doesn't support are rejected
# instead of dropped.

variable "adaptive_protection_auto_deploy" {
  description = "Rule that deploys the rules Adaptive Protection suggests (`evaluateAdaptiveProtectionAutoDeploy()`), as `google_compute_security_policy_rule.rule[\"adaptive-protection-auto-deploy\"]`. Requires `layer_7_ddos_defense_enable` and type CLOUD_ARMOR. `priority` and `action` are required when `enable` is true; `redirect` and `rate_limit` work as in `rules`."
  type = object({
    enable      = optional(bool, false)
    priority    = optional(number)
    action      = optional(string)
    description = optional(string, "Adaptive Protection auto-deploy")
    preview     = optional(bool, false)

    redirect = optional(object({
      type   = string
      target = optional(string)
    }))

    rate_limit = optional(object({
      exceed_action                        = string
      rate_limit_http_request_count        = number
      rate_limit_http_request_interval_sec = number
      ban_duration_sec                     = optional(number)
      ban_http_request_count               = optional(number)
      ban_http_request_interval_sec        = optional(number)
      enforce_on_key                       = optional(string)
      enforce_on_key_name                  = optional(string)
      enforce_on_key_configs = optional(list(object({
        enforce_on_key_type = string
        enforce_on_key_name = optional(string)
      })), [])
      exceed_redirect_options = optional(object({
        type   = string
        target = optional(string)
      }))
    }))
  })
  default  = {}
  nullable = false

  validation {
    condition = !var.adaptive_protection_auto_deploy.enable || (
      var.adaptive_protection_auto_deploy.priority == null ? false : (
        var.adaptive_protection_auto_deploy.priority >= 0 && var.adaptive_protection_auto_deploy.priority < 2147483647 &&
        floor(var.adaptive_protection_auto_deploy.priority) == var.adaptive_protection_auto_deploy.priority
      )
    )
    error_message = "adaptive_protection_auto_deploy.priority is required when enable is true and must be a whole number between 0 and 2147483646 (2147483647 is the default rule's)."
  }

  validation {
    condition = !var.adaptive_protection_auto_deploy.enable || can(regex(
      "^(allow|deny\\((403|404|502)\\)|redirect|rate_based_ban|throttle)$", var.adaptive_protection_auto_deploy.action
    ))
    error_message = "adaptive_protection_auto_deploy.action is required when enable is true and must be one of allow, deny(403), deny(404), deny(502), redirect, rate_based_ban or throttle."
  }

  validation {
    condition = !var.adaptive_protection_auto_deploy.enable || (
      var.layer_7_ddos_defense_enable && var.type == "CLOUD_ARMOR"
    )
    error_message = "adaptive_protection_auto_deploy requires layer_7_ddos_defense_enable = true and type = \"CLOUD_ARMOR\"."
  }

  validation {
    condition = !var.adaptive_protection_auto_deploy.enable || (
      contains(["rate_based_ban", "throttle"], coalesce(var.adaptive_protection_auto_deploy.action, "-")) == (var.adaptive_protection_auto_deploy.rate_limit != null) &&
      (var.adaptive_protection_auto_deploy.action == "redirect") == (var.adaptive_protection_auto_deploy.redirect != null)
    )
    error_message = "adaptive_protection_auto_deploy needs rate_limit exactly when action is rate_based_ban or throttle, and redirect exactly when action is redirect."
  }

  validation {
    condition = var.adaptive_protection_auto_deploy.redirect == null ? true : (
      var.adaptive_protection_auto_deploy.redirect.type == "EXTERNAL_302"
      ? var.adaptive_protection_auto_deploy.redirect.target != null
      : var.adaptive_protection_auto_deploy.redirect.type == "GOOGLE_RECAPTCHA" && var.adaptive_protection_auto_deploy.redirect.target == null
    )
    error_message = "adaptive_protection_auto_deploy.redirect.type must be EXTERNAL_302 (with a target) or GOOGLE_RECAPTCHA (without one)."
  }

  validation {
    condition = var.adaptive_protection_auto_deploy.rate_limit == null ? true : (
      can(regex("^(deny\\((403|404|429|502)\\)|redirect)$", var.adaptive_protection_auto_deploy.rate_limit.exceed_action)) &&
      (var.adaptive_protection_auto_deploy.rate_limit.exceed_action == "redirect") == (var.adaptive_protection_auto_deploy.rate_limit.exceed_redirect_options != null) &&
      (var.adaptive_protection_auto_deploy.rate_limit.exceed_redirect_options == null ? true : (
        var.adaptive_protection_auto_deploy.rate_limit.exceed_redirect_options.type == "EXTERNAL_302"
        ? var.adaptive_protection_auto_deploy.rate_limit.exceed_redirect_options.target != null
        : var.adaptive_protection_auto_deploy.rate_limit.exceed_redirect_options.type == "GOOGLE_RECAPTCHA" && var.adaptive_protection_auto_deploy.rate_limit.exceed_redirect_options.target == null
      )) &&
      !((var.adaptive_protection_auto_deploy.rate_limit.enforce_on_key != null || var.adaptive_protection_auto_deploy.rate_limit.enforce_on_key_name != null) && length(var.adaptive_protection_auto_deploy.rate_limit.enforce_on_key_configs) > 0) &&
      (var.adaptive_protection_auto_deploy.action == "rate_based_ban") == (var.adaptive_protection_auto_deploy.rate_limit.ban_duration_sec != null) &&
      (var.adaptive_protection_auto_deploy.rate_limit.ban_http_request_count == null) == (var.adaptive_protection_auto_deploy.rate_limit.ban_http_request_interval_sec == null) &&
      (var.adaptive_protection_auto_deploy.action == "rate_based_ban" || var.adaptive_protection_auto_deploy.rate_limit.ban_http_request_count == null)
    )
    error_message = "adaptive_protection_auto_deploy.rate_limit: exceed_action must be deny(403|404|429|502) or redirect; exceed_redirect_options exactly when exceed_action is redirect, with type EXTERNAL_302 (with a target) or GOOGLE_RECAPTCHA (without one); enforce_on_key and enforce_on_key_name, or enforce_on_key_configs, not both; ban_duration_sec exactly for rate_based_ban; ban_http_request_count and ban_http_request_interval_sec together and only for rate_based_ban."
  }
}

variable "default_rule_action" {
  description = "Action of the default rule, which matches all traffic at the lowest priority (2147483647): allow, deny(403), deny(404) or deny(502)."
  type        = string
  default     = "allow"
  nullable    = false

  validation {
    condition     = contains(["allow", "deny(403)", "deny(404)", "deny(502)"], var.default_rule_action)
    error_message = "default_rule_action must be one of allow, deny(403), deny(404) or deny(502)."
  }
}

variable "default_rule_description" {
  description = "Description of the default rule."
  type        = string
  default     = "Default rule, higher priority overrides it"
  nullable    = false
}

variable "description" {
  description = "Description of the security policy, at most 2048 characters."
  type        = string
  default     = null

  validation {
    condition     = var.description == null ? true : length(var.description) <= 2048
    error_message = "description can't exceed 2048 characters."
  }
}

variable "json_custom_config_content_types" {
  description = "Custom Content-Type header values to apply JSON parsing to. Requires json_parsing STANDARD (type CLOUD_ARMOR only). The provider keeps the last value when this goes back to []: change the list instead of emptying it."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = length(var.json_custom_config_content_types) == 0 || (var.type == "CLOUD_ARMOR" && var.json_parsing == "STANDARD")
    error_message = "json_custom_config_content_types requires type = \"CLOUD_ARMOR\" and json_parsing = \"STANDARD\"."
  }
}

variable "json_parsing" {
  description = "Whether to parse JSON request bodies: DISABLED, STANDARD or STANDARD_WITH_GRAPHQL. Type CLOUD_ARMOR only."
  type        = string
  default     = "DISABLED"
  nullable    = false

  validation {
    condition     = contains(["DISABLED", "STANDARD", "STANDARD_WITH_GRAPHQL"], var.json_parsing)
    error_message = "json_parsing must be one of DISABLED, STANDARD or STANDARD_WITH_GRAPHQL."
  }

  validation {
    condition     = var.json_parsing == "DISABLED" || var.type == "CLOUD_ARMOR"
    error_message = "json_parsing is an advanced option, which only policies of type CLOUD_ARMOR support."
  }
}

variable "labels" {
  description = "Labels of the security policy."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "layer_7_ddos_defense_enable" {
  description = "Enables Adaptive Protection for layer 7 DDoS detection. Type CLOUD_ARMOR only; required by adaptive_protection_auto_deploy."
  type        = bool
  default     = false
  nullable    = false

  validation {
    condition     = !var.layer_7_ddos_defense_enable || var.type == "CLOUD_ARMOR"
    error_message = "Adaptive Protection is only supported in policies of type CLOUD_ARMOR."
  }
}

variable "layer_7_ddos_defense_rule_visibility" {
  description = "Rule visibility of Adaptive Protection: STANDARD (opaque rules) or PREMIUM (transparent rules). Type CLOUD_ARMOR only."
  type        = string
  default     = "STANDARD"
  nullable    = false

  validation {
    condition     = contains(["STANDARD", "PREMIUM"], var.layer_7_ddos_defense_rule_visibility)
    error_message = "layer_7_ddos_defense_rule_visibility must be STANDARD or PREMIUM."
  }

  validation {
    condition     = var.layer_7_ddos_defense_rule_visibility == "STANDARD" || var.type == "CLOUD_ARMOR"
    error_message = "Adaptive Protection is only supported in policies of type CLOUD_ARMOR."
  }
}

variable "layer_7_ddos_defense_threshold_configs" {
  description = "Custom thresholds for Adaptive Protection detection and auto-deploy. Requires layer_7_ddos_defense_enable."
  type = list(object({
    name                                    = string
    auto_deploy_confidence_threshold        = optional(number)
    auto_deploy_expiration_sec              = optional(number)
    auto_deploy_impacted_baseline_threshold = optional(number)
    auto_deploy_load_threshold              = optional(number)
    detection_absolute_qps                  = optional(number)
    detection_load_threshold                = optional(number)
    detection_relative_to_baseline_qps      = optional(number)
    traffic_granularity_configs = optional(list(object({
      type                     = string
      value                    = optional(string)
      enable_each_unique_value = optional(bool)
    })), [])
  }))
  default  = []
  nullable = false

  validation {
    condition     = length(var.layer_7_ddos_defense_threshold_configs) == 0 || var.layer_7_ddos_defense_enable
    error_message = "layer_7_ddos_defense_threshold_configs requires layer_7_ddos_defense_enable = true."
  }
}

variable "log_level" {
  description = "Log level of the policy: NORMAL or VERBOSE. Type CLOUD_ARMOR only."
  type        = string
  default     = "NORMAL"
  nullable    = false

  validation {
    condition     = contains(["NORMAL", "VERBOSE"], var.log_level)
    error_message = "log_level must be NORMAL or VERBOSE."
  }

  validation {
    condition     = var.log_level == "NORMAL" || var.type == "CLOUD_ARMOR"
    error_message = "log_level is an advanced option, which only policies of type CLOUD_ARMOR support."
  }
}

variable "name" {
  description = "Name of the security policy. Changing it replaces the policy and all its rules; detach the policy from its backend services first (see \"Changing rules safely\" in the README)."
  type        = string
  nullable    = false
}

variable "project_id" {
  description = "ID of the project the security policy belongs to."
  type        = string
  nullable    = false
}

variable "recaptcha_redirect_site_key" {
  description = "reCAPTCHA site key for rules that redirect with type GOOGLE_RECAPTCHA."
  type        = string
  default     = null
}

variable "request_body_inspection_size" {
  description = "Maximum request body size the preconfigured WAF rules inspect: 8KB (the API's default), 16KB, 32KB, 48KB or 64KB (case-insensitive). Other values than 8KB need type CLOUD_ARMOR."
  type        = string
  default     = "8KB"
  nullable    = false

  validation {
    condition     = contains(["8KB", "16KB", "32KB", "48KB", "64KB"], upper(var.request_body_inspection_size))
    error_message = "request_body_inspection_size must be one of 8KB, 16KB, 32KB, 48KB or 64KB (case-insensitive)."
  }

  validation {
    condition     = upper(var.request_body_inspection_size) == "8KB" || var.type == "CLOUD_ARMOR"
    error_message = "request_body_inspection_size is an advanced option, which only policies of type CLOUD_ARMOR support."
  }
}

variable "rules" {
  description = <<-EOT
    Rules of the policy, keyed by rule name: the key is part of the address `google_compute_security_policy_rule.rule["<name>"]`.
    Each rule has a unique `priority` (0 to 2147483646, lower is evaluated first), an `action` (allow, deny(403|404|502),
    redirect, rate_based_ban or throttle) and exactly one kind: `src_ip_ranges`, `preconfigured_waf`,
    `threat_intelligence` or `expression` (CEL). `rate_limit` is required for rate_based_ban and throttle, `redirect`
    for redirect. `preconfigured_waf`, `waf_exclusions`, `redirect`, `rate_limit.exceed_redirect_options`,
    `header_action` and `recaptcha` need type CLOUD_ARMOR. See the README for an example per kind.
  EOT
  type = map(object({
    priority    = number
    action      = string
    description = optional(string)
    preview     = optional(bool, false)

    # Exactly one kind.
    src_ip_ranges = optional(list(string))
    preconfigured_waf = optional(object({
      rule_set         = string
      sensitivity      = optional(number, 4)
      opt_in_rule_ids  = optional(list(string), [])
      opt_out_rule_ids = optional(list(string), [])
    }))
    threat_intelligence = optional(object({
      feed       = string
      exclude_ip = optional(list(string), [])
    }))
    expression = optional(string)

    header_action = optional(list(object({
      name  = string
      value = string
    })), [])

    rate_limit = optional(object({
      exceed_action                        = string
      rate_limit_http_request_count        = number
      rate_limit_http_request_interval_sec = number
      ban_duration_sec                     = optional(number)
      ban_http_request_count               = optional(number)
      ban_http_request_interval_sec        = optional(number)
      enforce_on_key                       = optional(string)
      enforce_on_key_name                  = optional(string)
      enforce_on_key_configs = optional(list(object({
        enforce_on_key_type = string
        enforce_on_key_name = optional(string)
      })), [])
      exceed_redirect_options = optional(object({
        type   = string
        target = optional(string)
      }))
    }))

    recaptcha = optional(object({
      action_token_site_keys  = optional(list(string), [])
      session_token_site_keys = optional(list(string), [])
    }))

    redirect = optional(object({
      type   = string
      target = optional(string)
    }))

    waf_exclusions = optional(list(object({
      target_rule_set = string
      target_rule_ids = optional(list(string), [])
      request_cookie = optional(list(object({
        operator = string
        value    = optional(string)
      })), [])
      request_header = optional(list(object({
        operator = string
        value    = optional(string)
      })), [])
      request_query_param = optional(list(object({
        operator = string
        value    = optional(string)
      })), [])
      request_uri = optional(list(object({
        operator = string
        value    = optional(string)
      })), [])
    })), [])
  }))
  default  = {}
  nullable = false

  validation {
    condition = length([
      for name, rule in var.rules : name
      if length([for kind in [rule["src_ip_ranges"], rule["preconfigured_waf"], rule["threat_intelligence"], rule["expression"]] : kind if kind != null]) != 1
    ]) == 0
    error_message = "Each rule needs exactly one of src_ip_ranges, preconfigured_waf, threat_intelligence or expression. Rules: ${join(", ", [
      for name, rule in var.rules : name
      if length([for kind in [rule["src_ip_ranges"], rule["preconfigured_waf"], rule["threat_intelligence"], rule["expression"]] : kind if kind != null]) != 1
    ])}."
  }

  validation {
    condition     = length([for name, rule in var.rules : name if rule["src_ip_ranges"] == null ? false : length(rule["src_ip_ranges"]) < 1 || length(rule["src_ip_ranges"]) > 10]) == 0
    error_message = "src_ip_ranges takes 1 to 10 ranges per rule. Rules: ${join(", ", [for name, rule in var.rules : name if rule["src_ip_ranges"] == null ? false : length(rule["src_ip_ranges"]) < 1 || length(rule["src_ip_ranges"]) > 10])}."
  }

  validation {
    condition     = !contains(keys(var.rules), "adaptive-protection-auto-deploy")
    error_message = "The rule name adaptive-protection-auto-deploy is reserved for the rule of adaptive_protection_auto_deploy."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if rule["priority"] == null ? true : rule["priority"] < 0 || rule["priority"] >= 2147483647 || floor(rule["priority"]) != rule["priority"]
    ]) == 0
    error_message = "Rule priorities must be whole numbers between 0 and 2147483646; 2147483647 is the default rule's (default_rule_action). Rules: ${join(", ", [
      for name, rule in var.rules : name
      if rule["priority"] == null ? true : rule["priority"] < 0 || rule["priority"] >= 2147483647 || floor(rule["priority"]) != rule["priority"]
    ])}."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if !can(regex("^(allow|deny\\((403|404|502)\\)|redirect|rate_based_ban|throttle)$", rule["action"]))
    ]) == 0
    error_message = "Rule actions must be one of allow, deny(403), deny(404), deny(502), redirect, rate_based_ban or throttle. Rules: ${join(", ", [
      for name, rule in var.rules : name
      if !can(regex("^(allow|deny\\((403|404|502)\\)|redirect|rate_based_ban|throttle)$", rule["action"]))
    ])}."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if contains(["rate_based_ban", "throttle"], coalesce(rule["action"], "-")) != (rule["rate_limit"] != null) || (rule["action"] == "redirect") != (rule["redirect"] != null)
    ]) == 0
    error_message = "A rule needs rate_limit exactly when its action is rate_based_ban or throttle, and redirect exactly when its action is redirect. Rules: ${join(", ", [
      for name, rule in var.rules : name
      if contains(["rate_based_ban", "throttle"], coalesce(rule["action"], "-")) != (rule["rate_limit"] != null) || (rule["action"] == "redirect") != (rule["redirect"] != null)
    ])}."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if rule["redirect"] == null ? false : !(
        rule["redirect"]["type"] == "EXTERNAL_302" ? rule["redirect"]["target"] != null : rule["redirect"]["type"] == "GOOGLE_RECAPTCHA" && rule["redirect"]["target"] == null
      )
    ]) == 0
    error_message = "redirect.type must be EXTERNAL_302 (with a target) or GOOGLE_RECAPTCHA (without one). Rules: ${join(", ", [
      for name, rule in var.rules : name
      if rule["redirect"] == null ? false : !(
        rule["redirect"]["type"] == "EXTERNAL_302" ? rule["redirect"]["target"] != null : rule["redirect"]["type"] == "GOOGLE_RECAPTCHA" && rule["redirect"]["target"] == null
      )
    ])}."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if rule["rate_limit"] == null ? false : (
        !can(regex("^(deny\\((403|404|429|502)\\)|redirect)$", rule["rate_limit"]["exceed_action"])) ||
        (rule["rate_limit"]["exceed_action"] == "redirect") != (rule["rate_limit"]["exceed_redirect_options"] != null) ||
        (rule["rate_limit"]["exceed_redirect_options"] == null ? false : !(
          rule["rate_limit"]["exceed_redirect_options"]["type"] == "EXTERNAL_302"
          ? rule["rate_limit"]["exceed_redirect_options"]["target"] != null
          : rule["rate_limit"]["exceed_redirect_options"]["type"] == "GOOGLE_RECAPTCHA" && rule["rate_limit"]["exceed_redirect_options"]["target"] == null
        ))
      )
    ]) == 0
    error_message = "rate_limit.exceed_action must be deny(403), deny(404), deny(429), deny(502) or redirect; exceed_redirect_options is required exactly when it is redirect, with type EXTERNAL_302 (with a target) or GOOGLE_RECAPTCHA (without one). Rules: ${join(", ", [
      for name, rule in var.rules : name
      if rule["rate_limit"] == null ? false : (
        !can(regex("^(deny\\((403|404|429|502)\\)|redirect)$", rule["rate_limit"]["exceed_action"])) ||
        (rule["rate_limit"]["exceed_action"] == "redirect") != (rule["rate_limit"]["exceed_redirect_options"] != null) ||
        (rule["rate_limit"]["exceed_redirect_options"] == null ? false : !(
          rule["rate_limit"]["exceed_redirect_options"]["type"] == "EXTERNAL_302"
          ? rule["rate_limit"]["exceed_redirect_options"]["target"] != null
          : rule["rate_limit"]["exceed_redirect_options"]["type"] == "GOOGLE_RECAPTCHA" && rule["rate_limit"]["exceed_redirect_options"]["target"] == null
        ))
      )
    ])}."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if rule["rate_limit"] == null ? false : (rule["rate_limit"]["enforce_on_key"] != null || rule["rate_limit"]["enforce_on_key_name"] != null) && length(rule["rate_limit"]["enforce_on_key_configs"]) > 0
    ]) == 0
    error_message = "rate_limit takes enforce_on_key and enforce_on_key_name, or enforce_on_key_configs, not both. Rules: ${join(", ", [
      for name, rule in var.rules : name
      if rule["rate_limit"] == null ? false : (rule["rate_limit"]["enforce_on_key"] != null || rule["rate_limit"]["enforce_on_key_name"] != null) && length(rule["rate_limit"]["enforce_on_key_configs"]) > 0
    ])}."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if rule["rate_limit"] == null ? false : (
        (rule["action"] == "rate_based_ban") != (rule["rate_limit"]["ban_duration_sec"] != null) ||
        (rule["rate_limit"]["ban_http_request_count"] == null) != (rule["rate_limit"]["ban_http_request_interval_sec"] == null) ||
        (rule["action"] != "rate_based_ban" && rule["rate_limit"]["ban_http_request_count"] != null)
      )
    ]) == 0
    error_message = "rate_limit.ban_duration_sec is required exactly for rate_based_ban; ban_http_request_count and ban_http_request_interval_sec go together and only with rate_based_ban. Rules: ${join(", ", [
      for name, rule in var.rules : name
      if rule["rate_limit"] == null ? false : (
        (rule["action"] == "rate_based_ban") != (rule["rate_limit"]["ban_duration_sec"] != null) ||
        (rule["rate_limit"]["ban_http_request_count"] == null) != (rule["rate_limit"]["ban_http_request_interval_sec"] == null) ||
        (rule["action"] != "rate_based_ban" && rule["rate_limit"]["ban_http_request_count"] != null)
      )
    ])}."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if rule["preconfigured_waf"] == null ? false : (
        rule["preconfigured_waf"]["sensitivity"] < 0 || rule["preconfigured_waf"]["sensitivity"] > 4 ||
        floor(rule["preconfigured_waf"]["sensitivity"]) != rule["preconfigured_waf"]["sensitivity"] ||
        (rule["preconfigured_waf"]["sensitivity"] == 0 && length(rule["preconfigured_waf"]["opt_in_rule_ids"]) == 0) ||
        (length(rule["preconfigured_waf"]["opt_in_rule_ids"]) > 0 && length(rule["preconfigured_waf"]["opt_out_rule_ids"]) > 0)
      )
    ]) == 0
    error_message = "preconfigured_waf.sensitivity must be a whole number between 1 and 4 (0 enables no signatures; use opt_in_rule_ids instead), and a rule takes opt_in_rule_ids or opt_out_rule_ids, not both. Rules: ${join(", ", [
      for name, rule in var.rules : name
      if rule["preconfigured_waf"] == null ? false : (
        rule["preconfigured_waf"]["sensitivity"] < 0 || rule["preconfigured_waf"]["sensitivity"] > 4 ||
        floor(rule["preconfigured_waf"]["sensitivity"]) != rule["preconfigured_waf"]["sensitivity"] ||
        (rule["preconfigured_waf"]["sensitivity"] == 0 && length(rule["preconfigured_waf"]["opt_in_rule_ids"]) == 0) ||
        (length(rule["preconfigured_waf"]["opt_in_rule_ids"]) > 0 && length(rule["preconfigured_waf"]["opt_out_rule_ids"]) > 0)
      )
    ])}."
  }

  validation {
    condition = length([
      for name, rule in var.rules : name
      if rule["src_ip_ranges"] != null && (rule["recaptcha"] != null || length(rule["waf_exclusions"]) > 0)
    ]) == 0
    error_message = "recaptcha and waf_exclusions need an expression-based rule (preconfigured_waf, threat_intelligence or expression), not src_ip_ranges. Rules: ${join(", ", [
      for name, rule in var.rules : name
      if rule["src_ip_ranges"] != null && (rule["recaptcha"] != null || length(rule["waf_exclusions"]) > 0)
    ])}."
  }

  validation {
    condition = var.type == "CLOUD_ARMOR" || length([
      for name, rule in var.rules : name
      if rule["preconfigured_waf"] != null || length(rule["waf_exclusions"]) > 0 || rule["redirect"] != null || length(rule["header_action"]) > 0 || rule["recaptcha"] != null || try(rule["rate_limit"]["exceed_redirect_options"], null) != null
    ]) == 0
    error_message = "preconfigured_waf, waf_exclusions, redirect, rate_limit.exceed_redirect_options, header_action and recaptcha are only supported in policies of type CLOUD_ARMOR. Rules: ${join(", ", [
      for name, rule in var.rules : name
      if rule["preconfigured_waf"] != null || length(rule["waf_exclusions"]) > 0 || rule["redirect"] != null || length(rule["header_action"]) > 0 || rule["recaptcha"] != null || try(rule["rate_limit"]["exceed_redirect_options"], null) != null
    ])}."
  }
}

variable "type" {
  description = "Type of the security policy: CLOUD_ARMOR (backend services), CLOUD_ARMOR_EDGE (edge, e.g. Cloud CDN and Cloud Storage backends) or CLOUD_ARMOR_INTERNAL_SERVICE. Changing it replaces the policy and all its rules; detach the policy from its backend services first (see \"Changing rules safely\" in the README)."
  type        = string
  default     = "CLOUD_ARMOR"
  nullable    = false

  validation {
    condition     = contains(["CLOUD_ARMOR", "CLOUD_ARMOR_EDGE", "CLOUD_ARMOR_INTERNAL_SERVICE"], var.type)
    error_message = "type must be one of CLOUD_ARMOR, CLOUD_ARMOR_EDGE or CLOUD_ARMOR_INTERNAL_SERVICE."
  }
}

variable "user_ip_request_headers" {
  description = "Request headers, case-insensitive, to resolve the client's IP address from. Type CLOUD_ARMOR only."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = length(var.user_ip_request_headers) == 0 || var.type == "CLOUD_ARMOR"
    error_message = "user_ip_request_headers is an advanced option, which only policies of type CLOUD_ARMOR support."
  }
}
