# SPDX-FileCopyrightText: 2026 NephoSolutions srl
# SPDX-License-Identifier: Apache-2.0

terraform {
  # Child modules declare lower bounds only (optionally with an upper cap), never ~> pins.
  # 1.9: validations that refer to other variables (mocked providers in terraform test need 1.7).
  required_version = ">= 1.9"

  required_providers {
    google = {
      source = "hashicorp/google"
      # 7.26: fixes the update mask for rate_limit_options on google_compute_security_policy_rule.
      version = ">= 7.26, < 9"
    }
  }
}
