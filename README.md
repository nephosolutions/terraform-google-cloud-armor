# terraform-google-cloud-armor

Terraform module for a global [Google Cloud Armor](https://cloud.google.com/armor/docs) security policy in a project:
the policy with its advanced options and Adaptive Protection settings, plus every rule, including the default rule, as a
separate `google_compute_security_policy_rule` resource. Rules are one map keyed by rule name; each rule is one kind:
source IP ranges, a preconfigured WAF rule set, a threat intelligence feed or a CEL expression. Attaching the policy to a
backend service is the caller's job (`self_link` output).

## Usage

From the public registry:

```hcl
module "cloud_armor" {
  source  = "nephosolutions/cloud-armor/google"
  version = "1.0.0" # x-release-please-version

  project_id = "my-project"
  name       = "backend-policy"

  rules = {
    allow-office = {
      priority      = 100
      action        = "allow"
      src_ip_ranges = ["192.0.2.0/24"]
    }
  }
}

resource "google_compute_backend_service" "app" {
  # ...
  security_policy = module.cloud_armor.self_link
}
```

From the NephoSolutions private registry on HCP Terraform, which needs a token (`terraform login` or
`TF_TOKEN_app_terraform_io`):

```hcl
module "cloud_armor" {
  source  = "app.terraform.io/nephosolutions/cloud-armor/google"
  version = "1.0.0" # x-release-please-version

  # ...
}
```

## Rules

`rules` is a map keyed by rule name. The key is part of the resource address
`google_compute_security_policy_rule.rule["<name>"]`, so renaming a rule replaces it. Every rule has a unique
`priority` (0 to 2147483646, lower is evaluated first), an `action` (`allow`, `deny(403)`, `deny(404)`, `deny(502)`,
`redirect`, `rate_based_ban` or `throttle`), optional `description` and `preview`, and exactly one kind.

Source IP ranges (`versioned_expr = "SRC_IPS_V1"`):

```hcl
rules = {
  allow-office = {
    priority      = 100
    action        = "allow"
    src_ip_ranges = ["192.0.2.0/24", "198.51.100.7/32"]
  }
}
```

Preconfigured WAF rule set (`evaluatePreconfiguredWaf()`). `sensitivity` defaults to 4; `opt_out_rule_ids` drops single
signatures, `opt_in_rule_ids` evaluates only the listed ones at sensitivity 0:

```hcl
rules = {
  sqli = {
    priority          = 1000
    action            = "deny(403)"
    preconfigured_waf = { rule_set = "sqli-v33-stable", sensitivity = 2 }
  }
  xss = {
    priority          = 1010
    action            = "deny(403)"
    preconfigured_waf = { rule_set = "xss-v33-stable", opt_out_rule_ids = ["owasp-crs-v030301-id941180-xss"] }
    waf_exclusions = [{
      target_rule_set = "xss-v33-stable"
      request_cookie  = [{ operator = "EQUALS", value = "session" }]
    }]
  }
}
```

Threat intelligence feed (`evaluateThreatIntelligence()`, needs Cloud Armor Enterprise), optionally excluding addresses:

```hcl
rules = {
  tor-exit-nodes = {
    priority            = 2000
    action              = "deny(403)"
    threat_intelligence = { feed = "iplist-tor-exit-nodes", exclude_ip = ["192.0.2.10"] }
  }
}
```

CEL expression, here with a rate limit:

```hcl
rules = {
  throttle-login = {
    priority   = 3000
    action     = "throttle"
    expression = "request.path.startsWith('/login')"
    rate_limit = {
      exceed_action                        = "deny(429)"
      rate_limit_http_request_count        = 60
      rate_limit_http_request_interval_sec = 60
      enforce_on_key                       = "IP"
    }
  }
}
```

Options per rule: `rate_limit` (required for `rate_based_ban` and `throttle`), `redirect` (required for `redirect`:
`EXTERNAL_302` with a `target`, or `GOOGLE_RECAPTCHA` with `recaptcha_redirect_site_key`), `header_action`, `recaptcha`
(token site keys) and `waf_exclusions`. Policies of type `CLOUD_ARMOR_EDGE` and `CLOUD_ARMOR_INTERNAL_SERVICE` reject
preconfigured WAF rules, WAF exclusions, redirects (also as a rate limit's exceed action), header actions, reCAPTCHA
token options, the advanced options and Adaptive Protection. The API rejects other unsupported combinations at apply.

The default rule at priority 2147483647 matches all traffic; set its action with `default_rule_action` (`allow` by
default). With `layer_7_ddos_defense_enable`, `adaptive_protection_auto_deploy` adds the rule
`google_compute_security_policy_rule.rule["adaptive-protection-auto-deploy"]`, so that rule name is reserved.

## Changing rules safely

Each rule is its own resource, which keeps large changes within the project's rule quota: a rule that has to be
replaced is deleted before it is created again. The price is that the rule set is incomplete during an apply.

- Changing a rule's kind, action, expression or options updates it in place.
- Changing a rule's `priority` replaces it: between the delete and the create the rule doesn't exist, and traffic
  falls through to lower-priority rules or the default rule.
- Rename a rule with a `moved` block, which changes only its address in the state:

  ```hcl
  moved {
    from = module.cloud_armor.google_compute_security_policy_rule.rule["allow-office"]
    to   = module.cloud_armor.google_compute_security_policy_rule.rule["office"]
  }
  ```

  Without it, Terraform deletes the old rule and creates the new one in parallel, and the create can fail on the
  priority the old rule still holds.
- Swapping the priorities of two rules takes two applies: the creates run in parallel, and one collides with the other
  rule's old priority. Move one rule to a free priority first.
- Changing the policy's `name` or `type` replaces the policy and all its rules. Terraform deletes the rules first;
  deleting a policy that is still attached to a backend service then fails, and the attached policy is left with
  only its default rule. Detach the policy (or attach a temporary one) before such a change, and attach it again
  afterwards.
- Stage large reorderings: add the new rules with `preview = true` at free priorities, check the logs, then remove the
  old rules and turn preview off. For a deny rule, a temporary rule covering the gap keeps traffic blocked.

## Migrating from Google's module

This module is not a drop-in replacement for
[GoogleCloudPlatform/terraform-google-cloud-armor](https://github.com/GoogleCloudPlatform/terraform-google-cloud-armor).
That module keeps the rules inline in `google_compute_security_policy`; here each rule is a
`google_compute_security_policy_rule`. Import the existing rules (`import` blocks with the ID
`projects/<project>/global/securityPolicies/<policy>/priority/<priority>`) and the policy, then remove the old module
from state with a `removed` block instead of destroying it.

## Attribution

Feature set and expression logic derived from
[GoogleCloudPlatform/terraform-google-cloud-armor](https://github.com/GoogleCloudPlatform/terraform-google-cloud-armor)
v10.0.1 (Apache-2.0), modified. The derived files keep Google's copyright notice.

## Development

Install [pre-commit](https://pre-commit.com), [TFLint](https://github.com/terraform-linters/tflint) and
[terraform-docs](https://terraform-docs.io), then run before every commit:

```shell
pre-commit run --all-files
terraform test
```

The inputs and outputs below are generated by terraform-docs; don't edit them by hand. Releases are cut by
release-please from conventional commit titles (see [AGENTS.md](AGENTS.md)).

<!-- BEGIN_TF_DOCS -->
SPDX-FileCopyrightText: 2026 NephoSolutions srl
SPDX-License-Identifier: Apache-2.0

Manages a global Google Cloud Armor security policy in a project: the policy with its advanced options and
Adaptive Protection settings, and every rule, including the default rule, as a separate
`google_compute_security_policy_rule` resource. Attaching the policy to a backend service is the caller's job.

## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.9 |
| <a name="requirement_google"></a> [google](#requirement\_google) | >= 7.26, < 9 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_google"></a> [google](#provider\_google) | >= 7.26, < 9 |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [google_compute_security_policy.policy](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_security_policy) | resource |
| [google_compute_security_policy_rule.default_rule](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_security_policy_rule) | resource |
| [google_compute_security_policy_rule.rule](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_security_policy_rule) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_adaptive_protection_auto_deploy"></a> [adaptive\_protection\_auto\_deploy](#input\_adaptive\_protection\_auto\_deploy) | Rule that deploys the rules Adaptive Protection suggests (`evaluateAdaptiveProtectionAutoDeploy()`), as `google_compute_security_policy_rule.rule["adaptive-protection-auto-deploy"]`. Requires `layer_7_ddos_defense_enable` and type CLOUD\_ARMOR. `priority` and `action` are required when `enable` is true; `redirect` and `rate_limit` work as in `rules`. | <pre>object({<br/>    enable      = optional(bool, false)<br/>    priority    = optional(number)<br/>    action      = optional(string)<br/>    description = optional(string, "Adaptive Protection auto-deploy")<br/>    preview     = optional(bool, false)<br/><br/>    redirect = optional(object({<br/>      type   = string<br/>      target = optional(string)<br/>    }))<br/><br/>    rate_limit = optional(object({<br/>      exceed_action                        = string<br/>      rate_limit_http_request_count        = number<br/>      rate_limit_http_request_interval_sec = number<br/>      ban_duration_sec                     = optional(number)<br/>      ban_http_request_count               = optional(number)<br/>      ban_http_request_interval_sec        = optional(number)<br/>      enforce_on_key                       = optional(string)<br/>      enforce_on_key_name                  = optional(string)<br/>      enforce_on_key_configs = optional(list(object({<br/>        enforce_on_key_type = string<br/>        enforce_on_key_name = optional(string)<br/>      })), [])<br/>      exceed_redirect_options = optional(object({<br/>        type   = string<br/>        target = optional(string)<br/>      }))<br/>    }))<br/>  })</pre> | `{}` | no |
| <a name="input_default_rule_action"></a> [default\_rule\_action](#input\_default\_rule\_action) | Action of the default rule, which matches all traffic at the lowest priority (2147483647): allow, deny(403), deny(404) or deny(502). | `string` | `"allow"` | no |
| <a name="input_default_rule_description"></a> [default\_rule\_description](#input\_default\_rule\_description) | Description of the default rule. | `string` | `"Default rule, higher priority overrides it"` | no |
| <a name="input_description"></a> [description](#input\_description) | Description of the security policy, at most 2048 characters. | `string` | `null` | no |
| <a name="input_json_custom_config_content_types"></a> [json\_custom\_config\_content\_types](#input\_json\_custom\_config\_content\_types) | Custom Content-Type header values to apply JSON parsing to. Requires json\_parsing STANDARD (type CLOUD\_ARMOR only). The provider keeps the last value when this goes back to []: change the list instead of emptying it. | `list(string)` | `[]` | no |
| <a name="input_json_parsing"></a> [json\_parsing](#input\_json\_parsing) | Whether to parse JSON request bodies: DISABLED, STANDARD or STANDARD\_WITH\_GRAPHQL. Type CLOUD\_ARMOR only. | `string` | `"DISABLED"` | no |
| <a name="input_labels"></a> [labels](#input\_labels) | Labels of the security policy. | `map(string)` | `{}` | no |
| <a name="input_layer_7_ddos_defense_enable"></a> [layer\_7\_ddos\_defense\_enable](#input\_layer\_7\_ddos\_defense\_enable) | Enables Adaptive Protection for layer 7 DDoS detection. Type CLOUD\_ARMOR only; required by adaptive\_protection\_auto\_deploy. | `bool` | `false` | no |
| <a name="input_layer_7_ddos_defense_rule_visibility"></a> [layer\_7\_ddos\_defense\_rule\_visibility](#input\_layer\_7\_ddos\_defense\_rule\_visibility) | Rule visibility of Adaptive Protection: STANDARD (opaque rules) or PREMIUM (transparent rules). Type CLOUD\_ARMOR only. | `string` | `"STANDARD"` | no |
| <a name="input_layer_7_ddos_defense_threshold_configs"></a> [layer\_7\_ddos\_defense\_threshold\_configs](#input\_layer\_7\_ddos\_defense\_threshold\_configs) | Custom thresholds for Adaptive Protection detection and auto-deploy. Requires layer\_7\_ddos\_defense\_enable. | <pre>list(object({<br/>    name                                    = string<br/>    auto_deploy_confidence_threshold        = optional(number)<br/>    auto_deploy_expiration_sec              = optional(number)<br/>    auto_deploy_impacted_baseline_threshold = optional(number)<br/>    auto_deploy_load_threshold              = optional(number)<br/>    detection_absolute_qps                  = optional(number)<br/>    detection_load_threshold                = optional(number)<br/>    detection_relative_to_baseline_qps      = optional(number)<br/>    traffic_granularity_configs = optional(list(object({<br/>      type                     = string<br/>      value                    = optional(string)<br/>      enable_each_unique_value = optional(bool)<br/>    })), [])<br/>  }))</pre> | `[]` | no |
| <a name="input_log_level"></a> [log\_level](#input\_log\_level) | Log level of the policy: NORMAL or VERBOSE. Type CLOUD\_ARMOR only. | `string` | `"NORMAL"` | no |
| <a name="input_name"></a> [name](#input\_name) | Name of the security policy. Changing it replaces the policy and all its rules; detach the policy from its backend services first (see "Changing rules safely" in the README). | `string` | n/a | yes |
| <a name="input_project_id"></a> [project\_id](#input\_project\_id) | ID of the project the security policy belongs to. | `string` | n/a | yes |
| <a name="input_recaptcha_redirect_site_key"></a> [recaptcha\_redirect\_site\_key](#input\_recaptcha\_redirect\_site\_key) | reCAPTCHA site key for rules that redirect with type GOOGLE\_RECAPTCHA. | `string` | `null` | no |
| <a name="input_request_body_inspection_size"></a> [request\_body\_inspection\_size](#input\_request\_body\_inspection\_size) | Maximum request body size the preconfigured WAF rules inspect: 8KB (the API's default), 16KB, 32KB, 48KB or 64KB (case-insensitive). Other values than 8KB need type CLOUD\_ARMOR. | `string` | `"8KB"` | no |
| <a name="input_rules"></a> [rules](#input\_rules) | Rules of the policy, keyed by rule name: the key is part of the address `google_compute_security_policy_rule.rule["<name>"]`.<br/>Each rule has a unique `priority` (0 to 2147483646, lower is evaluated first), an `action` (allow, deny(403\|404\|502),<br/>redirect, rate\_based\_ban or throttle) and exactly one kind: `src_ip_ranges`, `preconfigured_waf`,<br/>`threat_intelligence` or `expression` (CEL). `rate_limit` is required for rate\_based\_ban and throttle, `redirect`<br/>for redirect. `preconfigured_waf`, `waf_exclusions`, `redirect`, `rate_limit.exceed_redirect_options`,<br/>`header_action` and `recaptcha` need type CLOUD\_ARMOR. See the README for an example per kind. | <pre>map(object({<br/>    priority    = number<br/>    action      = string<br/>    description = optional(string)<br/>    preview     = optional(bool, false)<br/><br/>    # Exactly one kind.<br/>    src_ip_ranges = optional(list(string))<br/>    preconfigured_waf = optional(object({<br/>      rule_set         = string<br/>      sensitivity      = optional(number, 4)<br/>      opt_in_rule_ids  = optional(list(string), [])<br/>      opt_out_rule_ids = optional(list(string), [])<br/>    }))<br/>    threat_intelligence = optional(object({<br/>      feed       = string<br/>      exclude_ip = optional(list(string), [])<br/>    }))<br/>    expression = optional(string)<br/><br/>    header_action = optional(list(object({<br/>      name  = string<br/>      value = string<br/>    })), [])<br/><br/>    rate_limit = optional(object({<br/>      exceed_action                        = string<br/>      rate_limit_http_request_count        = number<br/>      rate_limit_http_request_interval_sec = number<br/>      ban_duration_sec                     = optional(number)<br/>      ban_http_request_count               = optional(number)<br/>      ban_http_request_interval_sec        = optional(number)<br/>      enforce_on_key                       = optional(string)<br/>      enforce_on_key_name                  = optional(string)<br/>      enforce_on_key_configs = optional(list(object({<br/>        enforce_on_key_type = string<br/>        enforce_on_key_name = optional(string)<br/>      })), [])<br/>      exceed_redirect_options = optional(object({<br/>        type   = string<br/>        target = optional(string)<br/>      }))<br/>    }))<br/><br/>    recaptcha = optional(object({<br/>      action_token_site_keys  = optional(list(string), [])<br/>      session_token_site_keys = optional(list(string), [])<br/>    }))<br/><br/>    redirect = optional(object({<br/>      type   = string<br/>      target = optional(string)<br/>    }))<br/><br/>    waf_exclusions = optional(list(object({<br/>      target_rule_set = string<br/>      target_rule_ids = optional(list(string), [])<br/>      request_cookie = optional(list(object({<br/>        operator = string<br/>        value    = optional(string)<br/>      })), [])<br/>      request_header = optional(list(object({<br/>        operator = string<br/>        value    = optional(string)<br/>      })), [])<br/>      request_query_param = optional(list(object({<br/>        operator = string<br/>        value    = optional(string)<br/>      })), [])<br/>      request_uri = optional(list(object({<br/>        operator = string<br/>        value    = optional(string)<br/>      })), [])<br/>    })), [])<br/>  }))</pre> | `{}` | no |
| <a name="input_type"></a> [type](#input\_type) | Type of the security policy: CLOUD\_ARMOR (backend services), CLOUD\_ARMOR\_EDGE (edge, e.g. Cloud CDN and Cloud Storage backends) or CLOUD\_ARMOR\_INTERNAL\_SERVICE. Changing it replaces the policy and all its rules; detach the policy from its backend services first (see "Changing rules safely" in the README). | `string` | `"CLOUD_ARMOR"` | no |
| <a name="input_user_ip_request_headers"></a> [user\_ip\_request\_headers](#input\_user\_ip\_request\_headers) | Request headers, case-insensitive, to resolve the client's IP address from. Type CLOUD\_ARMOR only. | `list(string)` | `[]` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_id"></a> [id](#output\_id) | ID of the security policy (projects/<project>/global/securityPolicies/<name>). |
| <a name="output_name"></a> [name](#output\_name) | Name of the security policy. |
| <a name="output_self_link"></a> [self\_link](#output\_self\_link) | Self link of the security policy, to attach it to a backend service. |
<!-- END_TF_DOCS -->
