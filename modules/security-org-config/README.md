# Security Org Config Module

Configures org-wide security service enablement from the Audit account (delegated admin). Manages GuardDuty, Security Hub, Macie, Detective and Inspector with org-wide auto-enable and feature toggles.

Seven notes on behaviour, and one on the finding consumers:

- **What the designation already created** (`adopt_existing_guardduty_detector`, `adopt_existing_security_hub`, both default `false`). The moment `modules/security` designates this account as the GuardDuty and Security Hub organization administrator, AWS enables both services in it: a detector and a hub subscription exist here before this module runs for the first time, and the module's `CreateDetector` and `EnableSecurityHub` are refused (`a detector already exists for the current account`, `Account is already subscribed to Security Hub`). Two ways out, the first without a manual step: *(1) adopt* — with `adopt_existing_guardduty_detector = true` the module reads the account's single detector (`data.aws_guardduty_detector`) and attaches the features, the organization configuration, the members and the export to it; with `adopt_existing_security_hub = true` it creates no `aws_securityhub_account` and configures the organization configuration, the standards and the consumers on the hub that exists. What the module does not create it does not manage: the adopted detector keeps its own publishing frequency (the `adopted_guardduty_detector_frequency` check reports a `guardduty_export_frequency` that differs), and which standards the designation subscribed on the hub is not read. The data source fails the plan when no detector exists, so the switches belong to the account that is the designated administrator, and only to a state that does not already hold `aws_guardduty_detector.this[0]` or `aws_securityhub_account.this[0]`: on a state that does, the plan destroys the module's own detector and hub, which disables both services in this account. *(2) import* — for full management, import the two objects before the first apply: `terraform import 'aws_guardduty_detector.this[0]' <detector id>` and `terraform import 'aws_securityhub_account.this[0]' <account id>` (`aws guardduty list-detectors` names the id). Both imports used to be refused with `Invalid for_each argument` on `aws_guardduty_member.this`: `terraform import` treats a data source with `for_each` and no instance in the state as unknown, and the member map was derived from the two Organizations data sources even while selective coverage was off. The map is now the literal empty map without `selective_coverage_enabled`, so the imports go through; with the switch on they go through once an apply has read the data sources.
- **Who designates the delegated administrator.** This module does *not* make the delegated-admin designations (`aws_guardduty_organization_admin_account`, `aws_securityhub_organization_admin_account`, `aws_macie2_organization_admin_account`, `aws_detective_organization_admin_account`, `aws_inspector2_delegated_admin_account`). AWS accepts each service's `EnableOrganizationAdminAccount` only from the organization management account, so `modules/security` (management stack) designates the Audit account; this module runs *as* that designated administrator and owns what the administrator configures — the detector, the org configurations, the graph, the standards. A state that holds `aws_macie2_organization_admin_account.this` or `aws_detective_organization_admin_account.this` under this module is forgotten by the bundled `removed` blocks without an API call (a `DisableOrganizationAdminAccount` from the Audit account would be refused, as the designation is); the designation itself lives in the management stack.
- **GuardDuty feature propagation.** Every toggle in `guardduty_features` is carried to the members by one `aws_guardduty_organization_configuration_feature` per feature (`auto_enable = "ALL"` when on, `"NONE"` when off — so switching a feature off also reaches the members). The deprecated `datasources` block of `aws_guardduty_organization_configuration` is not set: it covers only S3 data events, EKS audit logs and EBS malware protection, so RDS login events, Lambda network logs and EKS runtime monitoring would be enabled on the Audit account's own detector but never auto-enabled for members. The attribute is computed in the provider, so leaving the block out plans no change on the org configuration itself. The `RDS_LOGIN_EVENTS` feature of this account's own detector carries a sub-configuration, `RDS_DATA_RISK`, which AWS enables with the feature and which the pinned provider (6.62.0) does not accept as a name; the module ignores changes to that detector feature's `additional_configuration` until a provider that knows the name is pinned.
- **Selective GuardDuty coverage** (`selective_coverage_enabled`, default `false`). Off, GuardDuty is enabled in every account of the organization (`auto_enable_organization_members = "ALL"`), and a non-empty `guardduty_deployment_targets` has no effect: the `guardduty_deployment_targets_warning` check reports it, nothing else changes, so a deployment that carries the list from before the switch existed plans no change. On, with a non-empty list, GuardDuty runs only in the listed accounts: the organization configuration becomes `"NONE"` (AWS enables GuardDuty in no account on its own) and one `aws_guardduty_member` per resolved account (`invite = false`, the organization form) enables it there. A 12-digit entry names one account; an OU id (`ou-…`) or root id (`r-…`) stands for every account at or below it. Either way an account becomes a member only while its Organizations state is `ACTIVE`: a suspended or closing account — listed directly or found below an OU — gets no member (`CreateMembers` would refuse it) and joins once it is active again. The administrator account is never its own member. The `guardduty_features` toggles keep reaching the members through the per-feature organization configuration. On with an empty list keeps `ALL`. *What the Audit account needs:* it resolves the targets itself, through `aws_organizations_account` (`DescribeAccount`, `ListParents`, `ListTagsForResource`) for account ids and `aws_organizations_organizational_unit_descendant_accounts` (`ListAccountsForParent`, `ListOrganizationalUnitsForParent`) for OU and root ids. AWS Organizations grants exactly these read-only calls to every delegated administrator, and the GuardDuty designation made by `modules/security` registers the Audit account as one; the role that runs the plan must allow `organizations:Describe*` and `organizations:List*` as well (the deployment role does). An account id that is not in the organization fails the plan with the id named. *The risk:* an account outside the targets — every account that joins the organization later included — gets no detector, so the organization's security posture narrows by configuration; and going from `ALL` to `NONE` disables GuardDuty in no account that already has it (AWS keeps the existing setting), so accounts enabled before the switch stay enabled as standalone accounts. Removing an account from the list destroys its member (`DeleteMembers`): the association with the administrator ends, GuardDuty stays enabled in the account until the account disables it itself. *Turning it off again:* set `selective_coverage_enabled = false` (or empty the list). The configuration returns to `ALL`, the members are destroyed, and AWS enables GuardDuty in every account again — up to 24 hours later. *Security Hub is not narrowed by the switch.* This module runs Security Hub's organization configuration in the local form (`auto_enable = true`, no central configuration), and selective Security Hub coverage needs the central configuration type with one configuration policy per target. The switch changes GuardDuty only; Security Hub keeps enabling itself in every account.
- **Security Hub standards** listed in `security_hub_standards` are subscribed in the delegated admin account (`aws_securityhub_standards_subscription`), the same form `modules/security` uses for the management account.
- **Macie and Detective** are skipped in the EU Sovereign Cloud — neither service is available in the `aws-eusc` partition. The decision is derived from the detected partition (`data.aws_partition.current`), so it does not depend on a caller passing `is_eusc`; the input stays available to force the same behaviour elsewhere. The `detective_partition_availability` check reports the Detective skip so the toggle never goes silently without effect; the Macie warning surface lives in `modules/security` (`macie_partition_availability`).
- **Inspector** (`enable_inspector`, default `false`; `inspector.tf`). On, `aws_inspector2_enabler` switches the scan types of `inspector_scan_types` on in this account (defaults: EC2 instances and ECR container images; Lambda standard and code scanning off, code scanning needs standard scanning), and `aws_inspector2_organization_configuration` auto-enables the same types for every account that joins the organization afterwards. Accounts already in the organization keep their own Inspector state — the module associates none of them. *Cost:* Inspector is billed per scanned resource (instance, image, function) in every account it reaches, so the toggle is off by default and off plans nothing. *Precondition:* `modules/security` must have designated this account (`enable_inspector` there), which in turn needs `inspector2.<dns suffix>` in the organization's `additional_aws_service_access_principals` — neither toggle adds the trusted access.
- **Finding consumers of the administrator** (`consumers.tf`). AWS ties the GuardDuty findings export, the Security Hub finding aggregator and the automation rules to the administrator account: an administrator's publishing destination also exports its members' findings, automation rules exist only in an administrator account and reach its members, and members inherit the administrator's cross-Region aggregation. This module therefore creates them here — into the central log bucket and key of `modules/logging` (management account), whose grants admit this account through `finding_export_source_account_ids` — together with the Macie classification export, the disabled controls of this account and the enrolment of the existing accounts as Security Hub members (`aws_securityhub_member`, `invite = false`; `auto_enable` of the organization configuration covers only accounts that join afterwards). Every consumer input defaults to "create nothing"; the Audit stack passes the configured values while `security_finding_consumers_in_audit` is on, and `modules/security` creates none of its own then. `security_hub_disabled_controls` disables this account's controls only — org-wide disablement needs Security Hub central configuration, which this module does not use. The `security_hub_members_enrolled` check reports automation rules without a single enrolled member.

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|----------|
| `enable_guardduty` | Enable GuardDuty org-wide configuration from the Audit account | `bool` | `false` | no |
| `enable_security_hub` | Enable Security Hub org-wide configuration from the Audit account | `bool` | `false` | no |
| `adopt_existing_guardduty_detector` | Read the detector the administrator designation created in this account (`data.aws_guardduty_detector`, the account's single one) instead of creating it; its publishing frequency is not managed. Only for a state without `aws_guardduty_detector.this[0]`, see the first note | `bool` | `false` | no |
| `adopt_existing_security_hub` | Configure the hub the administrator designation created in this account instead of enabling it (no `aws_securityhub_account`); the standards it subscribed are not read. Only for a state without `aws_securityhub_account.this[0]`, see the first note | `bool` | `false` | no |
| `enable_macie` | Enable Macie org-wide configuration from the Audit account | `bool` | `false` | no |
| `enable_detective` | Enable Detective org-wide configuration from the Audit account | `bool` | `false` | no |
| `enable_inspector` | Enable Inspector in this account and auto-enable the scan types of `inspector_scan_types` for the accounts that join the organization; billed per scanned resource. Needs the designation by `modules/security` | `bool` | `false` | no |
| `inspector_scan_types` | Scan types enabled here and auto-enabled for new member accounts: `ec2`, `ecr` (default on), `lambda`, `lambda_code` (default off; `lambda_code` needs `lambda`). At least one must be on | `object` | `{}` | no |
| `is_eusc` | Whether the deployment is in the EU Sovereign Cloud partition (disables Macie and Detective) | `bool` | `false` | no |
| `guardduty_features` | GuardDuty detector feature toggles for org-wide configuration | `object` | `{}` | no |
| `guardduty_deployment_targets` | Selective account/OU targets for GuardDuty (empty = org-wide). Effective only with `selective_coverage_enabled = true`; without the switch a non-empty list is reported as having no effect | `list(string)` | `[]` | no |
| `selective_coverage_enabled` | Make `guardduty_deployment_targets` effective: with a non-empty list the organization configuration stops auto-enabling members (`NONE`) and one GuardDuty member per listed account and per active account below each listed OU or root enables GuardDuty there only. `false` keeps the org-wide coverage (`ALL`) whatever the list holds | `bool` | `false` | no |
| `security_hub_standards` | Security Hub standards to enable org-wide. Each entry is either a plain ARN suffix string or an object with `arn_suffix` and `enabled`; disabled entries are documentation only. All entries of one list must share a type. | `list(any)` | `[]` | no |
| `central_log_bucket_name` | Central log bucket (logging module, management account) the GuardDuty findings export and the Macie classification export write to; empty creates no export | `string` | `""` | no |
| `guardduty_export_kms_key_arn` | KMS key ARN of the central log bucket, used by both exports; required when an export is configured | `string` | `""` | no |
| `guardduty_export_frequency` | Frequency of the GuardDuty findings export and of the administrator's detector (`FIFTEEN_MINUTES`, `ONE_HOUR`, `SIX_HOURS`); `null` creates no export and keeps the detector default | `string` | `null` | no |
| `guardduty_export_prefix` | S3 prefix of the GuardDuty export in the central log bucket; the same value as the logging module's `guardduty_export_prefix` | `string` | `"guardduty/"` | no |
| `macie_publish_sensitive_data_findings` | Write the Macie classification results to the central log bucket under `macie/classification-results/` | `bool` | `false` | no |
| `enable_security_hub_region_aggregation` | Create the cross-Region finding aggregator in the administrator account, which the members inherit | `bool` | `false` | no |
| `security_hub_aggregation_regions` | Regions the aggregator links; empty uses `ALL_REGIONS` | `list(string)` | `[]` | no |
| `security_hub_automation_rules` | Security Hub automation rules of the administrator (the same shape `modules/security` takes); at most 100 per account and Region | `list(object)` | `[]` | no |
| `security_hub_disabled_controls` | Controls to disable in the administrator account, per subscribed standard | `list(object)` | `[]` | no |
| `security_hub_member_account_ids` | Accounts to enrol as Security Hub members of this administrator (`invite = false`); never the administrator itself | `list(string)` | `[]` | no |

## Outputs

| Name | Description |
|------|-------------|
| `guardduty_detector_id` | GuardDuty detector ID in the Audit account (the adopted or the created detector) |
| `guardduty_org_configuration_id` | GuardDuty organization configuration ID |
| `security_hub_enabled` | Whether Security Hub org configuration is enabled |
| `macie_enabled` | Whether Macie org configuration is enabled (false in EUSC) |
| `detective_graph_arn` | Detective graph ARN in the Audit account |
| `guardduty_publishing_destination_arn` | S3 destination ARN of the GuardDuty findings export of the administrator (`null` without an export) |
| `security_hub_aggregator_arn` | ARN of the Security Hub finding aggregator of the administrator (`null` without aggregation) |
| `security_hub_member_ids` | Account ids enrolled as Security Hub members of this administrator |

## Resources

The module creates the resource types below, in `main.tf`, in `inspector.tf` and — the finding consumers — in `consumers.tf`. Which of them a run actually creates depends on the inputs — the `enable_*` toggles and the collections that are filled.

- `aws_guardduty_detector` (not with `adopt_existing_guardduty_detector`: the data source `aws_guardduty_detector` reads the existing one instead)
- `aws_guardduty_detector_feature`
- `aws_guardduty_organization_configuration`
- `aws_guardduty_organization_configuration_feature`
- `aws_guardduty_member` (only with `selective_coverage_enabled`; resolved through the data sources `aws_organizations_account` and `aws_organizations_organizational_unit_descendant_accounts`)
- `aws_guardduty_publishing_destination` (with a `time_sleep` in front of it)
- `aws_securityhub_account` (not with `adopt_existing_security_hub`)
- `aws_securityhub_organization_configuration`
- `aws_securityhub_standards_subscription`
- `aws_securityhub_standards_control`
- `aws_securityhub_finding_aggregator`
- `aws_securityhub_automation_rule`
- `aws_securityhub_member`
- `aws_macie2_account`
- `aws_macie2_classification_export_configuration`
- `aws_detective_graph`
- `aws_detective_organization_configuration`
- `aws_inspector2_enabler` (`inspector.tf`)
- `aws_inspector2_organization_configuration` (`inspector.tf`)

The delegated-admin designations (`aws_*_organization_admin_account`) are resources of `modules/security`, see the first note above.

## Usage Example

```hcl
module "security_org_config" {
  source = "./modules/security-org-config"

  enable_guardduty    = true
  enable_security_hub = true
  enable_macie        = true
  enable_detective    = true
  is_eusc             = false

  guardduty_features = {
    s3_protection          = true
    eks_audit_logs         = true
    ebs_malware_protection = true
    rds_protection         = true
    lambda_protection      = true
  }
}
```

## Further Documentation

- [Configuration Reference](../../docs/configuration-reference.md) — Full variable reference
- [Architecture](../../docs/architecture.md) — Module design and dependencies
