# SPDX-FileCopyrightText: 2026 NephoSolutions srl
# SPDX-License-Identifier: Apache-2.0

output "id" {
  description = "ID of the security policy (projects/<project>/global/securityPolicies/<name>)."
  value       = google_compute_security_policy.policy.id
}

output "name" {
  description = "Name of the security policy."
  value       = google_compute_security_policy.policy.name
}

output "self_link" {
  description = "Self link of the security policy, to attach it to a backend service."
  value       = google_compute_security_policy.policy.self_link
}
