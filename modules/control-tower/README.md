# Control Tower Module

Creates and manages an AWS Control Tower Landing Zone with service roles, centralized logging, and optional guardrails (controls) on organizational units.

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|----------|
| `management_account_id` | Management account ID for trust policies (resolved via aws_caller_identity when empty) | `string` | `""` | no |
| `audit_account_id` | Account ID of the Audit account | `string` | — | yes |
| `log_archive_account_id` | Account ID of the Log-Archive account | `string` | — | yes |
| `landing_zone_version` | Control Tower Landing Zone version (4.x only — the module builds the v4 manifest schema) | `string` | `"4.0"` | no |
| `governed_regions` | Regions under CT governance | `list(string)` | — | yes |
| `logging_retention_days` | Retention for CloudTrail logs in days | `number` | `365` | no |
| `access_logging_retention_days` | Retention for S3 access logs in days | `number` | `365` | no |
| `enable_identity_center` | Enable IAM Identity Center (SSO) | `bool` | `true` | no |
| `enable_organization_trail` | Whether Control Tower keeps its centralized logging — the organization-wide CloudTrail trail delivering into the Log Archive account. Disable only when an own organization trail replaces it | `bool` | `true` | no |
| `enable_backup_integration` | Whether Control Tower manages AWS Backup (manifest field `backup.enabled`). Default `false` keeps backup outside Control Tower — the backup module manages vaults and plans independently | `bool` | `false` | no |
| `centralized_logging_kms_key_arn` | ARN of the customer-managed KMS key for the centralized logging of the landing zone (manifest field `centralizedLogging.configurations.kmsKeyArn`). Empty writes no key and leaves the manifest unchanged; see [Centralized logging with a customer-managed key](#centralized-logging-with-a-customer-managed-key) | `string` | `""` | no |
| `control_tower_controls` | List of Control Tower controls (guardrails) to enable on specified OUs; each control may carry `parameters` (key/value pairs for the EnableControl API, values as JSON document strings) | `list(object)` | `[]` | no |
| `ou_name_to_arn` | Map of OU name to OU ARN for resolving control targets | `map(string)` | `{}` | no |
| `auto_enroll_ous` | OU names to register for Control Tower governance. With `register_ous_with_baseline` the module registers them (one `aws_controltower_baseline` per OU); without it the list stays a manual step that a `check` block reports | `list(string)` | `[]` | no |
| `register_ous_with_baseline` | Register the OUs of `auto_enroll_ous` from this module by enabling the `AWSControlTowerBaseline` on each of them, the OU ARN resolved through `ou_name_to_arn`. Default `false` plans no baseline; see [OU registration](#ou-registration) for an OU already registered by hand | `bool` | `false` | no |
| `ou_baseline_version` | Version of the `AWSControlTowerBaseline` enabled on each registered OU; must be compatible with `landing_zone_version` (`5.0` for landing zone 4.0) | `string` | `"5.0"` | no |
| `identity_center_enabled_baseline_arn` | ARN of the `IdentityCenterBaseline` enabled on the landing zone (`arn:<partition>:controltower:<region>:<account-id>:enabledbaseline/<id>`), passed as the `IdentityCenterEnabledBaselineArn` parameter of every OU baseline. Required when `register_ous_with_baseline` and `enable_identity_center` are both on, empty otherwise | `string` | `""` | no |

## Outputs

| Name | Description |
|------|-------------|
| `landing_zone_id` | Control Tower Landing Zone ID |
| `landing_zone_arn` | Control Tower Landing Zone ARN |
| `drift_status` | Control Tower Drift Status |
| `control_tower_control_count` | Number of Control Tower controls (guardrails) enabled |

## Resources

The module creates the resource types below, all of them in `main.tf`. Which of them a run actually creates depends on the inputs — the `enable_*` toggles and the collections that are filled.

- `aws_iam_role`
- `aws_iam_role_policy_attachment`
- `aws_iam_role_policy`
- `time_sleep`
- `aws_controltower_landing_zone`
- `aws_controltower_control`
- `aws_controltower_baseline` (only with `register_ous_with_baseline`)

## Usage Example

```hcl
module "control_tower" {
  source = "./modules/control-tower"

  audit_account_id       = "123456789012"
  log_archive_account_id = "210987654321"
  governed_regions       = ["eu-central-1", "us-east-1"]

  logging_retention_days        = 365
  access_logging_retention_days = 365
  enable_identity_center        = true

  control_tower_controls = [
    {
      # A control_identifier is the partition-neutral control name; the
      # module builds the control ARN from the current partition. A full
      # control ARN is passed through unchanged.
      control_identifier   = "AWS-GR_RESTRICT_ROOT_USER"
      organizational_units = ["Workloads"]
    },
    {
      # Region-aware controls take their parameters at enablement — without
      # AllowedRegions the region-deny control refuses to deploy.
      control_identifier   = "AWS-GR_REGION_DENY"
      organizational_units = ["Workloads"]
      parameters = [
        { key = "AllowedRegions", value = jsonencode(["eu-central-1", "eu-west-1"]) },
      ]
    },
  ]

  ou_name_to_arn = module.organization.ou_name_to_arn
}
```

### Control parameters

Each `control_tower_controls` entry may carry a `parameters` list. A
parameter is a `key`/`value` pair forwarded to the `EnableControl` API call:
the key is the PascalCase parameter name the control defines (for example
`AllowedRegions`), the value is a JSON document string — build it with
`jsonencode`. The module rejects malformed keys, non-JSON values and
duplicate keys per control at plan time, where the API would otherwise fail
late during apply. Parameters apply to every organizational unit the control
is enabled on.

### OU registration

Control Tower governs an OU once the OU is registered, which enables the
`AWSControlTowerBaseline` on it; controls apply to a registered OU only. The
module registers every OU of `auto_enroll_ous` when
`register_ous_with_baseline = true`:

```hcl
  auto_enroll_ous            = ["Workloads", "Sandbox"]
  register_ous_with_baseline = true
  ou_name_to_arn             = module.organization.ou_name_to_arn

  # Only when the landing zone uses IAM Identity Center (enable_identity_center,
  # the default): the enabled Identity Center baseline, from
  #   aws controltower list-enabled-baselines \
  #     --filter baselineIdentifiers=arn:aws:controltower:<region>::baseline/LN25R72TTG6IGPTQ
  identity_center_enabled_baseline_arn = "arn:aws:controltower:eu-central-1:123456789012:enabledbaseline/XAHXS7P6C4I453EZC"
```

With the toggle off (the default) nothing is planned and a `check` block lists
the OUs that are not registered by the module. The baseline version follows
the landing zone version (`ou_baseline_version`, `5.0` for landing zone 4.0).
A baseline update cannot be rolled back.

An OU that was registered by hand (console or CLI) already holds an enabled
baseline. `EnableBaseline` refuses a second one, so import the existing
baseline into the state before turning the toggle on. Its ARN is the
`enabledbaseline` entry whose `targetIdentifier` is the OU, from
`aws controltower list-enabled-baselines`:

```hcl
import {
  to = module.control_tower.aws_controltower_baseline.ou["Workloads"]
  id = "arn:aws:controltower:eu-central-1:123456789012:enabledbaseline/XAGF7TNOHRD7ES5VV"
}
```

One `import` block per registered OU, keyed by the OU name as it appears in
`auto_enroll_ous`. After the apply the blocks can be removed.

### Centralized logging with a customer-managed key

By default Control Tower encrypts the logging buckets of the Log Archive
account with SSE-S3. `centralized_logging_kms_key_arn` passes a
customer-managed key instead, as `centralizedLogging.configurations.kmsKeyArn`
of the manifest. Control Tower checks the key before it creates or updates
the landing zone: it must be enabled, symmetric, not a multi-Region key, in
the management account, and its key policy must admit the `config` and
`cloudtrail` service principals (Control Tower user guide, "Optionally
configure AWS KMS keys"). The logging module's log bucket key
(`module.logging.kms_key_arn`) is created in the management account, in the
Region the module is applied in. That Region has to be the home Region of
the landing zone. The key policy grants AWS Config what the guide lists.
CloudTrail gets `kms:GenerateDataKey*` under the trail encryption context of
that account and Region, but not the `kms:Decrypt` the guide's CloudTrail
statement also names. Should the check ask for it, append the guide's
statement through `central_log_bucket_policies.kms_attachments`. The
archived objects are read from the Audit account through the Log Archive
account's `aws-controltower-ReadOnlyExecutionRole`, so the key also has to
admit that role for `kms:Decrypt`. The logging module adds that statement
for every `control_tower_log_archive_role_arns` entry.

Two applies, in this order:

1. The logging module with
   `control_tower_log_archive_role_arns = ["arn:aws:iam::<log-archive-account>:role/aws-controltower-ReadOnlyExecutionRole"]`.
   The key policy admits the role before Control Tower reads the key.
2. This module with `centralized_logging_kms_key_arn = module.logging.kms_key_arn`.
   On an existing landing zone the change is an `UpdateLandingZone`
   operation; Control Tower encrypts new objects with the key and leaves the
   existing objects as they are.

An update whose key policy does not pass the check fails without changing
the landing zone. Neither path has been applied against a live landing zone;
the module tests check the manifest and the rendered key policy only.

## Further Documentation

- [Configuration Reference](../../docs/configuration-reference.md) — Full variable reference
- [Architecture](../../docs/architecture.md) — Module design and dependencies
