# Agent instructions

This repository is a Terraform child module published to the HCP Terraform private registry of the `nephosolutions`
organization as `app.terraform.io/nephosolutions/<name>/<provider>`. It was generated from
[terraform-module-template](https://github.com/nephosolutions/terraform-module-template).

## Rules

- Files: `main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`, plus one file per concern as it grows.
- Headers (REUSE): unlike the template, every `.tf` and `.tftest.hcl` file starts with the two SPDX lines
  (`SPDX-FileCopyrightText: <year> NephoSolutions srl`, `SPDX-License-Identifier: Apache-2.0`); in `main.tf` they open
  the `/** … */` block that terraform-docs renders as the README header. Files derived from
  GoogleCloudPlatform/terraform-google-cloud-armor keep Google's notice unchanged below ours, plus a "Modified by
  NephoSolutions" line. In `main.tf`, Google's notice is a second comment block below ours: terraform-docs reads
  only the first one, so the README header carries no Google notice. Files without a comment header go into
  `REUSE.toml`. `pre-commit run reuse --all-files` checks it.
- Layout: `main.tf` holds the policy (the module's main resource) and the locals only it uses; `rules.tf` holds the
  rule logic (normalization, generated expressions) and the rule resources. Submodules follow the same split.
- No provider blocks; declare `configuration_aliases` if callers must pass aliased providers.
- `versions.tf`: lower bounds with an optional upper cap (`">= 6.0"`, `">= 6.0, < 8"`), never `~>`. No
  `.terraform.lock.hcl` is committed.
- `snake_case` names that describe the purpose; never `this` or `main` as a resource name.
- Variables: `description` and explicit `type`, sorted alphabetically; object types with `optional()` instead of
  `map(any)`; `nullable = false` and `[]`/`{}` defaults for collections; `validation` for enums, ranges and formats;
  `sensitive = true` for secrets.
- Outputs: `description`, sorted alphabetically; collections are maps keyed like the `for_each`; no whole resource
  objects.
- `for_each` with keys known at plan time; `count` only as an on/off switch.
- Resource addresses are part of the contract: renaming one needs a `moved` block.
- Tests: plan-only `terraform test` with `mock_provider`, asserting on keys, counts and validations, not computed IDs.
  No `examples/` directory and no Terratest unless the owner asks for it.
- Never edit the section between `<!-- BEGIN_TF_DOCS -->` and `<!-- END_TF_DOCS -->`; pre-commit regenerates it.

## Commits and releases

- Pull requests are squash-merged; the PR title becomes the commit and must follow
  [Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `docs:`, `chore:`, ...). The
  "PR Title" check enforces it.
- release-please turns merged commits into a release PR (version bump, `CHANGELOG.md`, README usage version).
  Merging that PR tags `vX.Y.Z`, and HCP Terraform publishes the tag to the private registry. Unless a GitHub App
  is configured (see `.github/workflows/release-please.yaml`), the release PR's checks run only after a maintainer
  clicks "Approve workflows to run".
- `CHANGELOG.md` is created by the first release PR and maintained by release-please; don't edit released sections
  by hand, and don't add a heading or intro before the first release (release-please would move it below the entry).
- Semver: `fix` → patch, `feat` → minor, `feat!`/`BREAKING CHANGE:` → major. A breaking change is a removed or renamed
  variable or output, a new required variable, a changed resource address without a `moved` block, or a raised
  minimum Terraform or provider version.

## Checks

CI (`.github/workflows/checks.yaml`) runs the same static checks as tfc-organization's shared workflows; required
checks are "Terraform Checks", "YAML Lint" and "PR Title". Locally:

```shell
terraform fmt -recursive
terraform init -backend=false
terraform validate
tflint --init && tflint
terraform test            # if tests/ exists
pre-commit run --all-files
```

Never run `terraform apply` or `destroy` from this repository; it has no workspace.
