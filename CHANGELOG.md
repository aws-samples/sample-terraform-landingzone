# Changelog

This file lists what changed in the published repository, one section per version, newest first.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.5.46] - 2026-12-17

No change in the published repository; a deployment of 0.5.45 plans no change with this version.

## [0.5.45] - 2026-12-17

### Changed

- The cross-account helper of the stacks (`stacks/*/cross_account.hcl`) exports the assumed
  role's keys from positional parameters instead of a printf format. The behaviour does not
  change; a deployment of 0.5.44 plans no change with this version.

## [0.5.44] - 2026-12-16

No change in the published repository; a deployment of 0.5.43 plans no change with this version.

## [0.5.43] - 2026-12-11

No change in the published repository; a deployment of 0.5.42 plans no change with this version.

## [0.5.42] - 2026-12-04

Version 0.5.41 was never released; its changes are part of this release.

### Added

- Security-org-config stack: `adopt_existing_guardduty_detector` and `adopt_existing_security_hub`
  in `env/common.hcl` (default `false`, the previous behaviour), passed by
  `stacks/audit/security-org-config` and offered commented out in `env/common.hcl.example`. Set
  both to `true` on a fresh deployment, where the administrator designation has already created
  the GuardDuty detector and the Security Hub subscription in the Audit account: the unit then
  reads the existing detector and configures the existing hub (see Fixed). Never set them for a
  state that already holds the unit's own detector and hub: there `true` plans their destruction,
  which disables both services in the Audit account. A deployment that sets nothing plans as
  before.
- Upgrade note: with none of the new keys (`adopt_existing_guardduty_detector`,
  `adopt_existing_security_hub`, `guardduty_malware_protection_trusted_access`) set in
  `env/common.hcl` the plan of every stack is unchanged, except: (a) with accounts in
  `finding_export_source_account_ids` (the Audit account when the finding consumers run there) the
  next logging plan updates the central log bucket policy in place with the two reader statements;
  (b) while `enable_security`, `enable_guardduty` and the EBS malware feature are on, the
  organization's trusted access list gains `malware-protection.guardduty.<dns suffix>` (set
  `guardduty_malware_protection_trusted_access = false` to keep the list as it was); (c) the
  GuardDuty features no longer show a change on every plan. With
  `deployment_role_narrow_grants = true` the next apply adds `guardduty:ListDetectors` to the
  inline policy. Upgrading from 0.5.40: the 0.5.41 changes apply too. The stacks of this release
  were applied end to end against one real organization in the `eu-central-1` region, with the
  default switches plus the two adopt switches: an apply on all 14 deployed stacks and a second
  plan with no changes. Not run against a real account: the Inspector designation and enabler order
  (`enable_inspector`), the endpoint-policy lookup, monitoring, Control Tower, Macie, Audit Manager
  (AWS no longer accepts new registrations for it), the second partition, the networking stack and
  every switch that is off by default. GuardDuty enrols the organization's accounts as members up
  to 24 hours after `auto_enable_organization_members = ALL` is set.

### Changed

- Security and security-org-config modules: a Security Hub standards subscription waits up to 15
  minutes for `READY` instead of the provider's 3 (on a hub enabled in the same run the standards
  took about 4 minutes). Accounts module: closing an account waits up to 20 minutes for
  `SUSPENDED` instead of 10 (a close took between 10 and 11 minutes). Neither wait appears in a
  plan; an existing deployment sees no change.
- Deployment-role module: the narrow policy `role-inline-policy-narrow.json` grants the read-only
  `guardduty:ListDetectors`, which reading the adopted detector needs: 107 enumerated actions in
  place of the seven `service:*` grants, 262 actions in total, 8293 compact characters (limit
  10240). The default document is unchanged. The policies README carries the measured counts.
- Security module: the warning for an empty `audit_account_id` says that the empty value is
  expected in `stacks/audit/security-config` and keeps the repair hint for
  `stacks/management/security`. No resource change.
- Guides: Getting Started and Operations say to enter the checkout by its real path, never through
  a symlinked directory, because through a symlink Terragrunt sees no dependency edges and runs
  every unit at once. Operations gives the order for switching `enable_audit_manager` off
  (`stacks/management/security` first, then the organization-wide run) and a troubleshooting row
  for the `ConstraintViolationException` a single run produces. Getting Started adds the
  `list-members` read at its GuardDuty check with the 24-hour enrolment window, and says what a
  fresh deployment sees without and with the two adopt switches. `docs/configuration-reference.md`
  and the module READMEs of logging and security-org-config describe the new keys and inputs.
- Live probes: several fixes found by running them against a real organization.

### Fixed

- Security-org-config module: the Audit account's first apply no longer fails on the GuardDuty
  detector and the Security Hub subscription that the administrator designation created (`a
  detector already exists`, `Account is already subscribed`). With
  `adopt_existing_guardduty_detector = true` the module reads the account's single detector and
  attaches the features, the organization configuration, the members and the export to it; with
  `adopt_existing_security_hub = true` it creates no hub and configures the organization
  configuration, the standards and the finding consumers on the existing one. The adopted detector
  keeps its own publishing frequency; the check `adopted_guardduty_detector_frequency` reports a
  `guardduty_export_frequency` that differs. The output `guardduty_detector_id` names the adopted
  or the created detector. `terraform import` of the detector and the hub, refused until now with
  `Invalid for_each argument` on `aws_guardduty_member.this`, goes through while selective coverage
  is off.
- Logging module and stack: the GuardDuty findings export can be created from the Audit account.
  `CreatePublishingDestination` to a prefix checks `s3:ListBucket` and `s3:GetObject` for the
  calling role, which sat in another account than the central log bucket, so the apply failed. The
  new input `guardduty_export_reader_role_arns` (default empty, the policy unchanged) grants each
  listed role `s3:ListBucket` on the bucket, limited to the export prefix, and `s3:GetObject` on the
  objects under it, in two statements after the generated ones. `stacks/management/logging` passes
  the `account_access_role_name` role of every account in `finding_export_source_account_ids`.
- Organization stack: Malware Protection for EC2 can be auto-enabled for the organization. It needs
  trusted access for `malware-protection.guardduty.<dns suffix>`, which only the management account
  may grant. `stacks/management/organization` now derives the principal while `enable_security`,
  `enable_guardduty` and `guardduty_features.ebs_malware_protection` are on;
  `guardduty_malware_protection_trusted_access` in `env/common.hcl` (default `null`, the derivation)
  overrides it with `false` or `true`. `env/common.hcl.example` no longer suggests the service as a
  delegated administrator, which Organizations refuses.
- Security and security-org-config modules: the GuardDuty features no longer show a change on
  every plan. The `EKS_ADDON_MANAGEMENT` sub-configuration is always submitted, `DISABLED` while
  EKS runtime monitoring is off. Changes to the `RDS_DATA_RISK` sub-configuration that AWS reports
  on the RDS login events feature, which the pinned provider (6.62.0) cannot name, are ignored on
  the detector feature and on the organization configuration feature, where the missing block had
  forced a replacement on every plan.

## [0.5.41] - 2026-12-04

### Added

- Security and security-org-config modules: `enable_inspector` (default `false`), passed by
  `stacks/management/security` and `stacks/audit/security-org-config` from `env/common.hcl` with
  the module defaults as fallback. On, the security module designates the Audit account as the
  Amazon Inspector delegated administrator (the Organizations registration paired with Inspector's
  own designation), and the security-org-config module enables the scan types of
  `inspector_scan_types` in that account (EC2 instances and ECR container images by default; Lambda
  standard scanning and Lambda code scanning off, code scanning needs standard scanning; at least
  one type must be on) and auto-enables the same types for every account that joins the
  organization afterwards. Accounts already in the organization keep their own Inspector state;
  the module associates none of them. Inspector is billed per scanned resource in every account it
  reaches. Precondition neither toggle adds: `inspector2.<dns suffix>` in
  `additional_aws_service_access_principals`, or the registration is refused. Off, both modules
  plan nothing. The module tests check plans only; the designation and the enabler have not run
  against an account.
- Security module: with `enable_macie = true` and `macie_automated_discovery` left `null`, the new
  check `macie_automated_discovery_unmanaged` warns in every plan that Macie turns the automated
  sensitive data discovery on by default for the administrator's organization and bills the
  objects it analyses, while the module changes nothing about it. Set the key to `false` to turn
  the discovery off, or to `true` to manage it on. A warning, not a failure; the default stays
  `null`, so no existing deployment plans a change. In the `aws-eusc` partition, where the module
  already skips Macie, the check stays silent.
- Bootstrap module: `deletion_protection_enabled` (default `false`). On, DynamoDB refuses to delete
  the state lock table, whether by `terraform destroy` or by a console click, until the switch is
  applied off again; the module sets no `prevent_destroy`, so a destroy stays two applies (switch
  off and apply, then destroy). The state bucket is unaffected. `stacks/management/bootstrap`
  passes the key from `env/common.hcl` (fallback `false`), and `env/common.hcl.example` offers it
  commented out. A deployment without the key plans no change.
- Networking module: endpoint policy support is checked at plan time. Not every service accepts a
  VPC endpoint policy, and a policy on such a service failed at apply only. For every interface
  endpoint that carries a `policy` or `policy_name`, the module now reads the service description
  from AWS (by the full service name and the Interface type the endpoint sends), and the check
  block `interface_endpoint_policy_supported` warns about each service that takes none. The
  warning changes nothing in the plan: the endpoint and its policy stay as declared. An entry
  without a policy causes no lookup, so a configuration without endpoint policies makes no extra
  API call.
- Releases: every release uploads a `SHA256SUMS` file beside the module archive and lists it on
  the release page beside the archive. It holds one line, the archive's SHA-256 sum; check a
  download with `sha256sum -c SHA256SUMS` in the directory that holds the archive.
- Upgrade note: with none of the new keys (`enable_inspector`, `inspector_scan_types`,
  `deletion_protection_enabled`) set in `env/common.hcl` the plan of every stack is unchanged,
  except that an `accounts` entry whose `description` or `tags`, or a `default_tags` key or value,
  contains characters outside the AWS Organizations tag pattern now fails at plan time (such an
  entry could not apply before: `CreateAccount` refused it). Two warnings can appear without a
  plan change: `macie_automated_discovery_unmanaged` while Macie is enabled and
  `macie_automated_discovery` is `null`, and `interface_endpoint_policy_supported` for an interface
  endpoint whose policy names a service that takes none; the latter adds one read of the service
  per interface endpoint with a policy. None of the code of 0.5.41 has run against a real account
  except the plan-time checks; the Inspector designation and enabler order and the endpoint-policy
  lookup are untested live.

### Changed

- Guide `docs/configuration-reference.md`: the `accounts` and `default_tags` rows of the accounts
  module name the tag pattern validations (the `default_tags` row also names the length and `aws:`
  prefix check the variable has carried); the security and security-org-config tables gained
  `enable_inspector` and `inspector_scan_types`, the bootstrap table `deletion_protection_enabled`.
  `env/common.hcl.example` gained `deletion_protection_enabled` (commented out),
  `enable_inspector = false` with the trusted-access precondition, and a commented
  `inspector_scan_types` example. The module READMEs of accounts (tag pattern), bootstrap (deletion
  protection), networking (endpoint policy check), security (Inspector designation, Macie warning)
  and security-org-config (Inspector scan types) describe the new behaviour. Documentation only; no
  resource changes.

### Fixed

- Accounts module: an account description or tag outside the AWS Organizations tag pattern fails
  at plan time, not at `CreateAccount`. `description` becomes the account's `Description` tag, and
  Organizations accepts tag keys and values only from `^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$` (letters,
  digits, spaces and `_ . : / = + - @`); a comma or a parenthesis in the description passed the
  plan and made `CreateAccount` fail with `InvalidInputException` after the OU had been created.
  Three validations now check every `description`, every `tags` key and value and every
  `default_tags` key and value against the pattern and name it in the message. A deployment whose
  descriptions and tags are inside the pattern plans no change; one outside it now fails at plan
  time instead of at apply.
- Security-org-config module README: the selective-coverage note said a directly listed 12-digit
  GuardDuty target is "taken as named"; since 0.5.40 the module gives a listed account a member
  only while its Organizations state is `ACTIVE`, as it does for the accounts below a listed OU.
  The note now says so. Documentation only, no plan change.

## [0.5.40] - 2026-11-30

### Added

- Stacks: the module inputs added in 0.5.37, 0.5.38 and 0.5.39 are now set through
  `env/common.hcl`. Each stack reads its key with the module's own default as the fallback, so a
  deployment that sets none of the keys plans no change, and a key set switches exactly the module
  input of the same name. The keys and the stack each lands in: `account_move_action` (default
  `log`) in `stacks/management/organization`; `resource_policy_enforcement_evaluator` (default
  `external`) and `resource_policy_evaluator_log_retention_days` (default `365`) in
  `stacks/management/security`; `account_defaults` in `stacks/audit/security-config`, with the same
  expression and the same fallback (every switch off) as `stacks/management/security`, so the Audit
  account's account-level defaults are set by the same key as the management account's;
  `selective_coverage_enabled` (default `false`) in `stacks/audit/security-org-config`, beside
  `guardduty_deployment_targets`, which the same file already sets. The organization stack also
  derives `declared_account_ous` from the `accounts` list: one entry per account, e-mail address to
  the name of its declared OU, taken as the last segment of `organizational_unit_name` (a path such
  as `Workloads/Dev` names `Dev`), the rule the accounts module applies; an entry placed by
  `organizational_unit_id` alone has no OU name and is left out; without an `accounts` list the map
  is empty, the module default. At the default `log` the map is inert: the module reads it only
  into the function's environment with `report` or `enforce`, so the plan of an existing deployment
  is unchanged. Two edges: the module checks every value of the map against `organizational_units`
  whatever the action, so an `accounts` entry whose OU name is not a declared OU fails the
  organization plan; and `enforce` needs a non-empty map, so a deployment without an
  `accounts` list cannot enforce. Under `enforce` an account placed by `organizational_unit_id`
  alone is not in the map and is treated as undeclared. This supersedes the notes of 0.5.37, 0.5.38
  and 0.5.39 that `account_move_action`, `declared_account_ous`,
  `resource_policy_enforcement_evaluator`, `resource_policy_evaluator_log_retention_days` and
  `selective_coverage_enabled` are module inputs only, and the note of 0.5.36 that
  `stacks/audit/security-config` does not pass `account_defaults`. Upgrade note: with none of the
  new keys set in `env/common.hcl` the plan of every stack is unchanged; a key set switches exactly
  the module input of the same name; with `selective_coverage_enabled = true` a directly listed
  account that is not `ACTIVE` is skipped and gets no GuardDuty member until it is active again.
  None of this code has run against a real account: the stack inputs were rendered by terragrunt
  against the example configuration and compared with the module defaults; no plan ran against an
  account.

### Changed

- Guide `docs/configuration-reference.md`: the Global Configuration table gained four rows
  (`account_move_action`, `resource_policy_enforcement_evaluator`,
  `resource_policy_evaluator_log_retention_days`, `selective_coverage_enabled`), the
  `account_defaults` row names both security stacks, and the two security module rows that said
  "Module input only" now name the key of `env/common.hcl` that sets the input.
  `env/common.hcl.example` gained a commented example for `account_move_action`,
  `resource_policy_evaluator_log_retention_days` and `selective_coverage_enabled`; the
  `resource_policy_enforcement_evaluator` example no longer says that no stack reads the key, and
  the `account_defaults` comment names both stacks. The deployment-role module README now gives the
  narrow policy's real action count: `role-inline-policy-narrow.json` replaces the seven `service:*`
  grants by 106 enumerated actions, not 98, and holds 261 actions in total. Documentation only; no
  resource changes.

### Fixed

- Security-org-config module: with `selective_coverage_enabled = true`, an account named directly
  by its 12-digit id in `guardduty_deployment_targets` got a GuardDuty member whatever its
  Organizations state, while an account below a listed OU or root was taken only when `ACTIVE`;
  `CreateMembers` refuses a suspended or closing account, so such a list could not apply. Both
  paths now apply the same `ACTIVE` filter, read from the account's Organizations state, and the
  account gets its member once it is active again. Off by default: the filter lives inside the
  member map, which is empty while the switch is `false`, so the plan at the default is unchanged.
  With the switch on, a deployment that lists a suspended or closing account by id loses that
  account's member from the plan and nothing else. The module tests check plans only; nothing has
  run against an account.

## [0.5.39] - 2026-11-30

### Added

- Security-org-config module: `selective_coverage_enabled` (default `false`) makes
  `guardduty_deployment_targets` effective. Off, nothing changes: GuardDuty stays enabled in every
  account of the organization (`auto_enable_organization_members = "ALL"`), a non-empty list has no
  effect and the module's check says so, so a deployment that already carries the list plans no
  change. On, with a non-empty list, GuardDuty runs only in the listed accounts: the organization
  configuration becomes `NONE` (AWS enables GuardDuty in no account on its own) and one GuardDuty
  member per resolved account (`aws_guardduty_member`, `invite = false`) enables it there. A
  12-digit entry names one account; an OU id (`ou-...`) or root id (`r-...`) stands for every
  account at or below it whose Organizations state is `ACTIVE`. The Audit account resolves the ids
  itself through AWS Organizations (`DescribeAccount` for an account id; `ListAccountsForParent` and
  `ListOrganizationalUnitsForParent` below an OU or root), the read-only calls AWS grants every
  delegated administrator; the role that runs the plan must allow `organizations:Describe*` and
  `organizations:List*` as well (the deployment role does). An account id that is not in the
  organization fails the plan with the id named. The administrator account is never its own member;
  the `guardduty_features` toggles keep reaching the members through the per-feature organization
  configuration; on with an empty list keeps `ALL`. What the switch costs: an account outside the
  targets, every account that joins the organization later included, gets no detector; going from
  `ALL` to `NONE` disables GuardDuty in no account that already has it, so accounts enabled before
  the switch stay enabled on their own; removing an account from the list deletes its member, which
  ends the association with the administrator while GuardDuty stays enabled in the account.
  Switching off again (`false`, or an empty list) returns the configuration to `ALL`, destroys the
  members, and AWS enables GuardDuty in every account again, up to 24 hours later. Security Hub is
  not narrowed by the switch: the module runs Security Hub's organization configuration in the local
  form (`auto_enable = true`, no central configuration), and Security Hub keeps enabling itself in
  every account. The narrow deployment role policy (`deployment_role_narrow_grants = true`) gains
  `guardduty:CreateMembers`, `guardduty:GetMembers`, `guardduty:DisassociateMembers` and
  `guardduty:DeleteMembers` (the document grows from 8160 to 8267 characters, limit 10240); the
  default policy with `guardduty:*` is unchanged. The switch is a module input only; no stack passes
  it yet, so a deployment through `stacks/` keeps the org-wide coverage. The module README describes
  the switch, its costs and what the Audit account needs. Upgrade note: with the default the plan is
  unchanged, also for a deployment that already carries a non-empty `guardduty_deployment_targets`.
  Two questions only a run against an organization answers, both unknown today: whether the
  GuardDuty API accepts the member setting `NONE` beside the per-feature setting `ALL`, and whether
  deleting an enabled organization member succeeds without a prior disassociate. None of this code
  has run against a real account yet; the module tests check plans only.

### Fixed

- Security module, shipped resource-policy evaluator
  (`resource_policy_enforcement_evaluator = "shipped"`; `external`, the default, is not touched and
  its plan is unchanged): three fixes. An item above the AWS Config size limit arrives as an
  oversized notification that carries only a summary; the function now reads the item itself from
  the Config API (`config:GetResourceConfigHistory` for the resource at the summary's capture time)
  and evaluates it like any other item, where it used to fail the invocation; a failed or empty
  lookup makes the evaluation fail, it never reports COMPLIANT. For that read the function's role
  gains the read-only action `config:GetResourceConfigHistory` on resource `*` (the action takes no
  resource-level permission). An `aws:PrincipalOrgID` condition counts as a restriction to the
  organization only under a positive operator (`StringEquals`, `StringLike`, their `ForAnyValue:`
  forms, each with or without the `IfExists` suffix); any other operator (`StringNotEquals`,
  `StringEqualsIgnoreCase`, `ArnLike`, a `ForAllValues:` form) is judged as no restriction, so a
  wildcard principal with nothing else and a principal of another account are NON_COMPLIANT. This
  reports more NON_COMPLIANT, never fewer: a statement that was accepted because of such an operator
  is NON_COMPLIANT from now on. A `CanonicalUser` principal in an S3 bucket policy names no account
  and is no longer reported as another account; `AWS` and `Federated` principals are judged as
  before. The module README section on the shipped evaluator describes the three behaviours. Upgrade
  note: with `shipped` the first apply updates the evaluator's role policy (one added statement) and
  the function code once in place; nothing else changes. None of this code has run against a real
  account yet: the handler tests use stub clients, the module tests check plans only.

## [0.5.38] - 2026-11-30

### Added

- Security module: `resource_policy_enforcement_evaluator` chooses the evaluator behind the resource
  policy enforcement Config rules. `external` (the default) keeps today's behaviour: the rules use
  `resource_policy_enforcement_lambda_arn` and exist only while it is set; the plan is unchanged.
  `shipped` packages the module's own detection-only function `tlz-resource-policy-evaluator` with
  its role, its own log group (encrypted with the module's Lambda log key; retention
  `resource_policy_evaluator_log_retention_days`, default `365` days, `0` = never expire) and the
  permission for AWS Config to invoke it, and every rule of `resource_policy_enforcement` points at
  that function; the ARN must then be empty. The function exists only while at least one entry is
  enabled. It detects only: for each changed resource it reads the resource policy from the
  configuration item, compares it with the entry's `policy_template` and reports NON_COMPLIANT for
  a missing baseline statement (the template's statements are found by their `Sid`), a `Sid` that
  appears more than once, an appended `Allow` statement open to every principal without any
  condition, or an appended `Allow` statement that reaches outside the organization (a principal of
  another account without an `aws:PrincipalOrgID` condition, or an `aws:PrincipalOrgID` condition
  naming another organization); service principals and `Deny` statements are not judged. A resource
  of another type, a deleted resource and a service-linked role are NOT_APPLICABLE; anything the
  function cannot read makes the evaluation fail, it never reports COMPLIANT on an exception.
  Supported types: the S3 bucket policy, the KMS key policy, the IAM role trust policy, the ECR
  repository policy, the SNS topic policy and the SQS queue policy. The configuration item of a
  Secrets Manager secret carries no policy, so that type is refused with `shipped`; keep `external`
  for it. Plan-time rejections with `shipped`: a set `resource_policy_enforcement_lambda_arn`, an
  enabled entry of an unsupported type, a template statement without a `Sid`, and no organization id
  (an `aws:PrincipalOrgID` condition in the template or the input parameter `organizationId`). The
  function's role grants `config:PutEvaluations` and its own logging only, so a finding never
  changes a policy. Remediation is unchanged: an entry's `remediation_action` creates a manual
  remediation configuration (`automatic = false`), and nothing is remediated without an operator
  starting it. Run a new `shipped` deployment detection-only for one evaluation cycle first and read
  the NON_COMPLIANT annotations before adding a remediation. Both inputs are module inputs only; no
  stack passes them yet, so a deployment through `stacks/` always gets `external`. The section "The
  shipped evaluator" of the security module README and two rows of `docs/configuration-reference.md`
  describe the inputs. Upgrade note: with the default the plan is unchanged; `shipped` (with the ARN
  empty and at least one enabled entry) adds the function, its role and role policy, its log group,
  the module's Lambda log key where no other function of the module needed it yet, and the Config
  invoke permission, and points every resource policy enforcement rule at the function. Not
  verified against a recorded configuration item: the ECR repository policy path
  (`configuration.RepositoryPolicyText`) is taken from the CloudFormation property name; should AWS
  Config record the policy under another field, every ECR repository is reported NON_COMPLIANT for
  a missing baseline statement. None of this code has run against a real account yet: the handler
  was run on sample configuration items of AWS, the module tests check plans only.

## [0.5.37] - 2026-11-30

### Added

- Organization module: `account_move_action` chooses what the account move function does with an
  account created or moved outside the configuration: `log` (the default) writes the `CreateAccount`
  and `MoveAccount` events to its log group and changes nothing, as before; `report` publishes to
  the SCP change alert topic what `enforce` would do and moves nothing; `enforce` attaches the
  quarantine SCP to an account whose e-mail is not in the new map `declared_account_ous` (account
  e-mail address to the name of its declared OU) and moves it into the quarantine OU, and moves an
  account back to its declared OU after a move by a caller that is not exempt. Exempt callers are
  the roles `OrganizationAccountAccessRole`, `AWSControlTowerExecution` and `TLZDeploymentRole`, the
  function's own role `tlz-account-move-lambda`, each recognized by its exact name, and the
  principals in `scp_revert_exempt_principal_arns`; list the principal Terraform runs as. A move
  into the quarantine OU is never undone; an account whose declared OU cannot be resolved is logged
  as `NOT MOVED` and not moved; a call AWS refused is left alone; a move or attach that fails
  raises, so the function retries it. Account creation is asynchronous: the account ID of a new
  account comes from the `CreateAccountResult` service event, which `report` and `enforce` add to
  the rule, and its e-mail from `DescribeAccount`. Plan-time checks: `report` and `enforce` require
  `enable_account_move_automation` and `quarantine_ou_name`; `enforce` requires a non-empty
  `declared_account_ous`; `report` requires `enable_scp_revert_detection` for its topic. Set
  `report` first and read the findings before enforcing. Both inputs are module inputs only; no
  stack passes them yet. The function has no dead-letter queue: a call that fails after its retries
  stays in the function's log group only. An operator who moves accounts by console under `enforce`
  without being listed in `scp_revert_exempt_principal_arns` sees every move whose destination is
  neither the account's declared OU nor the quarantine OU undone within seconds.

### Security

- The account move role holds `organizations:MoveAccount` and `organizations:AttachPolicy` with
  `enforce` only; `report` adds `sns:Publish` on the alert topic and the data-key grant on the
  topic's key; `log` keeps the read-only document (`DescribeAccount`, `ListParents`) unchanged.
  Upgrade note: with `enable_account_move_automation = true` the first apply updates the account
  move function once in place (new code); at the default `account_move_action = "log"` the role
  policy, the rule and the log group are unchanged. With the toggle off nothing changes. `report`
  also updates the rule's event pattern and adds the function's environment and two statements to
  the role policy; `enforce` adds `MoveAccount` and `AttachPolicy` to it. None of this code has run
  against a real account yet; the module tests and the handler tests use stub clients.

## [0.5.36] - 2026-11-30

### Added

- Stacks: the module inputs added in 0.5.33 and 0.5.34 are now set through `env/common.hcl`. Each
  stack reads its keys with the module's own default as the fallback, so a deployment that sets
  none of the keys plans no change. The keys and the stack each lands in: `filter_by_state`,
  `alternate_contacts` and `primary_contact` (accounts); `create_config_service_linked_role`
  (member-roles); `register_ous_with_baseline`, `ou_baseline_version`,
  `identity_center_enabled_baseline_arn` and `centralized_logging_kms_key_arn` (control-tower);
  `control_tower_log_archive_role_arns` (logging); `endpoint_zone_name_map_enabled` (networking);
  `scp_revert_attach_policy_action` (organization); `account_defaults` (security). The per-entry
  networking fields (`interface_endpoint_allowed_cidrs` on a VPC entry, `route_table_associations`
  and `route_table_propagations` on a `customer_gateways` or `tgw_connect_attachments` entry, and
  `transit_gateway.encryption_support`) need no key of their own: they are set in the `vpcs`,
  `transit_gateway`, `customer_gateways` and `tgw_connect_attachments` objects, which the
  networking stack passes through unchanged. The organization stack adds `account.<dns suffix>` to
  the trusted service access list only while `alternate_contacts` or `primary_contact` is set.
  Not wired: `stacks/audit/security-config` does not pass `account_defaults`, so the Audit
  account's account-level defaults stay at the module default. Upgrade note: with none of the keys
  set the plan of every stack is unchanged; a key set switches exactly the module input of the same
  name; with `alternate_contacts` or `primary_contact` set, the organization stack adds trusted
  access for `account.amazonaws.com` on the next apply, which the contacts need, so apply the
  organization stack first.

### Changed

- Guide `docs/configuration-reference.md`: the Global Configuration table gained twelve rows, one
  per key above, and the nine module rows that said "Module input only: no stack passes it" now
  name the key of `env/common.hcl` that sets the input. `env/common.hcl.example` gained one
  commented example per key (`account_defaults` already had one; its note that no stack reads the
  key is corrected). Documentation only; no resource changes.

## [0.5.35] - 2026-11-30

### Changed

- Guide `docs/configuration-reference.md`: the accounts table lists `alternate_contacts` and
  `primary_contact`, the two inputs 0.5.34 added to module `accounts`. Documentation only; no
  resource changes.

### Fixed

- Module `networking`: a range in `interface_endpoint_allowed_cidrs` that equals the hosting VPC's
  own configured `cidr`, or the configured `cidr` of a VPC with `use_central_endpoints` that
  consumes the central endpoints, no longer plans a second HTTPS rule identical to the module's own
  on the default endpoint security group; AWS refused that duplicate with
  `InvalidPermission.Duplicate` and the apply failed. The module's own rule (the rule for the VPC
  CIDR, or the consumer rule that names the consuming VPC) stays. A VPC fed by an IPAM pool has no
  configured `cidr` at plan time, so its allocated range must not be listed in
  `interface_endpoint_allowed_cidrs`; listed, it still fails the apply, and the module's own rule
  admits it once it is allocated (see the module README). Upgrade note: an existing deployment sees
  no plan change unless the list names such a range, which could not apply before; that deployment
  loses the duplicate rule and keeps the module's own rule.

## [0.5.34] - 2026-11-29

### Added

- Module `control-tower`: `register_ous_with_baseline = true` registers every OU of
  `auto_enroll_ous` with Control Tower by enabling the `AWSControlTowerBaseline` on it, one
  `aws_controltower_baseline` per OU, at `ou_baseline_version` (default `5.0`, for landing zone 4.0)
  and, for a landing zone that uses IAM Identity Center, with
  `identity_center_enabled_baseline_arn`. The default `false` plans nothing; the check block keeps
  listing the OUs the module did not register, and now names the toggle and the console path. An OU
  registered by hand already holds a baseline: the module README shows the `import` block that
  adopts it before the toggle goes on. No stack passes the input yet.
- Module `control-tower`: `centralized_logging_kms_key_arn` passes a customer-managed key as
  `centralizedLogging.configurations.kmsKeyArn` of the landing zone manifest; a key id or alias ARN
  is rejected at plan time. Module `logging`: `control_tower_log_archive_role_arns` adds one key
  policy statement that grants the Log Archive account's `aws-controltower-ReadOnlyExecutionRole`
  `kms:Decrypt` on the log bucket key. Apply the logging module first, then the landing zone update,
  which is an `UpdateLandingZone` on an existing landing zone. Both inputs default to empty and
  leave the manifest and the key policy as they are. The key policy grants CloudTrail
  `kms:GenerateDataKey*` under the trail encryption context, not the `kms:Decrypt` the Control Tower
  user guide's CloudTrail statement also names; should Control Tower's key check ask for it, append
  the statement through `central_log_bucket_policies.kms_attachments`. Neither path has been applied
  against a live landing zone; the module tests check the manifest and the rendered key policy. No
  stack passes either input yet.
- Module `networking`: `route_table_associations` (at most one) and `route_table_propagations` on a
  `customer_gateways` or `tgw_connect_attachments` entry associate the VPN or Connect attachment
  with a Transit Gateway route table and propagate its BGP routes, as for a Direct Connect gateway.
  Both default route table switches of the gateway are off in this module, so a connection without
  the two lists carries no traffic until it is associated. Empty lists, the default, plan nothing
  new. No stack passes the fields yet.
- Module `networking`: `endpoint_zone_name_map_enabled = true` names the zone of a central interface
  endpoint after the service's own private DNS name, so `ecr.dkr` becomes
  `dkr.ecr.<region>.<dns suffix>`, and adds a `*.` alias beside the apex for services whose clients
  use per-resource host names (ECR, API Gateway, S3, SageMaker notebooks and others). An explicit
  `hosted_zone_name` wins.
  The default `false` keeps today's zone names; switched on, a zone whose name changes is replaced,
  with its records and associations. The name table has not been measured against AWS; a name it
  gets wrong resolves nothing for that service until `hosted_zone_name` overrides it. No stack
  passes the input yet.
- Module `networking`: `transit_gateway.encryption_support = "enable"` turns on Encryption Support
  of the gateway, so traffic between attached VPCs in VPC Encryption Controls enforce mode crosses
  it encrypted. Enabling is charged per attached VPC, can take days, and is refused by AWS on a
  gateway with Connect or peering attachments, multicast or security group referencing. Unset, the
  default, writes nothing and leaves a deployed gateway as it is. No stack passes the field yet.
- Module `organization`: `scp_revert_attach_policy_action` adds `AttachPolicy` to the SCP change
  detection with `report` (alert only) or `detach` (the auto-revert function also detaches a policy
  attached by hand to a root, OU or account this module attaches SCPs to; an attachment the module
  declares, a target it does not manage and a call AWS refused are left alone). `detach` requires
  `enable_scp_auto_revert` and grants the function's role `organizations:DetachPolicy`. The default
  `none` keeps the rule, its alerts and the role's policy as they are. Upgrade note: the function's
  code changed, so with `enable_scp_auto_revert = true` the first apply updates the function once in
  place, with no change in what it reverts. No stack passes the input yet.
- Module `security`: `account_defaults` sets three account-level defaults of the current region, one
  resource per switch. `imdsv2_required` makes IMDSv2 the default for new instances,
  `ami_block_public_access` blocks new public sharing of AMIs, `vpc_block_public_access` turns on
  VPC Block Public Access in mode `block-bidirectional` or `block-ingress`. The settings are
  regional and account-wide, so they also reach VPCs, AMIs and instances outside this repository;
  the VPC block cuts the internet paths of every VPC of the region without an exclusion, and the AMI
  block stays in place when its switch goes off again (lift it by hand). The module README lists
  what each switch interrupts. All three default to off and create nothing; no stack passes the
  input yet, and `env/common.hcl.example` carries the key as a commented example.
- Module `accounts`: `alternate_contacts` (keyed by `BILLING`, `OPERATIONS`, `SECURITY`) and
  `primary_contact` are written into every account the module creates, by the management account.
  The organization needs trusted access for AWS Account Management (`account.amazonaws.com`, through
  the organization module's `additional_aws_service_access_principals`); until then every contact
  call fails with `AccessDeniedException`. The fields are checked at plan time against the limits of
  the Account Management API. A contact type removed from `alternate_contacts` is deleted from every
  account on the next apply; a `primary_contact` set back to `null` is only forgotten, because the
  API has no delete for it. Both default to empty and plan nothing. No stack passes either input
  yet.

### Changed

- Module `control-tower`: the OU registration check names `register_ous_with_baseline` and the
  console path instead of claiming the provider has no resource for OU registration. The message
  changes, no resource does.

### Fixed

- Module `networking`: central interface endpoints are reachable from the VPCs that consume them.
  The default endpoint security group admitted HTTPS from the endpoint's own VPC only, so a VPC with
  `use_central_endpoints` resolved the service to the central endpoint and was dropped there. The
  module now adds one HTTPS ingress rule per consuming VPC (its primary CIDR) to the default group
  of the hosting VPC; `interface_endpoint_allowed_cidrs` on the hosting VPC entry admits ranges the
  module does not know (another account, a secondary CIDR, an on-premises network), one rule per
  CIDR, default empty. A central endpoint on its own `security_group` gets neither rule and is
  unchanged. Upgrade note: a deployment with a central endpoint on the default group and consuming
  VPCs creates those rules on the first apply; nothing is replaced. Everything else plans no change.

## [0.5.33] - 2026-11-26

### Added

- Module `accounts`: a new check names every account whose state is not `ACTIVE`
  (`PENDING_ACTIVATION`, `SUSPENDED`, `PENDING_CLOSURE`, `CLOSED`) on every plan. The new input
  `filter_by_state` (default `false`) leaves such accounts out of `active_account_ids` and
  `active_account_ou_ids`, so no downstream stack configures them; with the default, both outputs are
  unchanged. A plan that creates an account shows Terraform's own "known after apply" warning for the
  check once, in the plan that creates it. No stack passes the input yet.
- Module `member-roles`: with `create_config_service_linked_role = true` it creates the AWS Config
  service-linked role `AWSServiceRoleForConfig` in the member account, the role every Config recorder
  references. The default `false` plans nothing and keeps the `create-service-linked-role` step of the
  getting-started guide; an account that already has the role needs an import first. No stack passes
  the input yet.
- `make config-check` names a misspelt key in `env/common.hcl` before the plan: it lists every key of
  `env/common.hcl` and `env/accounts.hcl` that neither the matching `*.example` file nor any unit
  reads, with the closest known key as a hint. It warns by default;
  `CONFIG_CHECK=strict make config-check` fails on a finding. No plan or apply changes.

### Changed

- Module `organization`: the plan-time SCP quota check allows 10 directly attached service control
  policies per root, OU or account, the limit AWS Organizations raised from 5; the module README and
  the operations guide state 10. A target with six to ten declared SCPs now plans instead of being
  rejected; deployments with five or fewer per target see no change.
- Module `service-quotas`: the README and the troubleshooting table of the operations guide document
  the recovery when an increase request is already open (the first apply of that entry fails with
  `ResourceAlreadyExistsException`; the `terragrunt import` that adopts it) and name
  `QuotaExceededException`, the cap on open requests, as a hard stop.

### Fixed

- Module `logging`: flow logs of member accounts reach the central log bucket. The `delivery.logs`
  grants on the bucket policy and the log bucket key admit every account of the organization
  (`aws:SourceOrgID`) and write under `AWSLogs/<account>/`; before, both named the deploying account
  alone, so a VPC or Transit Gateway flow log created in any other account was refused. The next
  logging plan updates the bucket policy and the key policy in place.
- Module `logging`: the organization trail no longer records its own log deliveries as S3 data
  events. The `S3DataEvents` selector excludes the objects of the central log bucket and, when
  enabled, of the separate access-logs bucket; before, every log file CloudTrail or S3 server access
  logging wrote into those buckets produced a data event that was written back into the same bucket.
  With `cloudtrail_s3_data_events = true` (the default), the next apply updates the trail's event
  selector once in place. Everything else plans no change.

### Security

- Module `logging`: vended-log delivery is scoped to the organization. The `delivery.logs` grants
  require `aws:SourceOrgID` and the `aws:SourceArn` of the region's logs service, so an account
  outside the organization, or one removed from it, is refused.

## [0.5.32] - 2026-11-25

### Security

- Module `organization`: the SCP auto-revert function exempts a caller by its exact role name only
  (`OrganizationAccountAccessRole`, `AWSControlTowerExecution`, `TLZDeploymentRole` and the module's
  two function roles, read from the role ARN after its path or from the assumed-role ARN). Before, a
  caller ARN that merely contained `-Deployment` or one of those names was never reverted. A role of
  your own goes in `scp_revert_exempt_principal_arns`. With `enable_scp_auto_revert = true`, the next
  apply updates the function in place; from then on a caller exempt only by such a substring is
  reverted, so list it in `scp_revert_exempt_principal_arns` before the upgrade.

### Changed

- `make test` runs the module tests in parallel, up to `TEST_JOBS` (default 8) at once beside the
  Python suite, with one provider cache for every module; `TEST_INIT_JOBS=<n>` initializes n
  directories at once instead. `make clean` also removes the `.terraform` directories of the modules
  and customizations.

### Fixed

- Module `logging`: with `cloudwatch_log_account_subscription` enabled, the record-processor Lambda on
  and no `selection_criteria`, the account-wide policy now excludes the processor's own log group
  `/aws/lambda/<firehose_processor_function_name>`; before, the processor's runtime lines re-entered
  the pipeline it serves without end. Such a deployment replaces the subscription policy on its next
  apply, a few seconds without the account-wide subscription; an explicit `selection_criteria` plans
  no change.
- Module `monitoring`: log-group onboarding skips the landing zone's own execution log groups by
  default (`excluded_log_group_patterns`: the onboarding function, the SNS forwarder and the record
  processor); an explicit list replaces the default. With onboarding on and the default list, the
  next apply updates the function's environment variable `LOG_EXCLUDED_PATTERNS` in place.
- Module `organization`: a failed SCP revert raises, so Lambda retries it and, after the retries,
  delivers the event to the dead-letter queue; before, it returned status 500, which an asynchronous
  invocation counts as success.
- Module `security`: the Session Manager instance policy grants `logs:DescribeLogGroups` in its own
  statement on `*` (the action takes no resource, so the grant scoped to the log-group ARN was a
  denial) and adds `kms:Decrypt` and `kms:DescribeKey` on the session key. With the policy attached
  and `session_manager_cloudwatch_log_group` or `session_manager_kms_key_id` set, the next apply
  updates it once in place; elsewhere the plan is empty.

## [0.5.31] - 2026-11-12

### Fixed

- Logging: with `enable_separate_access_logs_bucket = true`, the first plan after 0.5.30 moves the
  central bucket's access logging configuration in place to its new address; before, it destroyed
  and created it, which could leave access logging off. With the default `false`, the plan removes
  the bucket's logging into itself, as intended.
- Stack `audit/security-org-config` enrols the management account as a Security Hub member of the
  Audit account: with `env/accounts.hcl` left empty, it reads the management account id from the
  organization unit. With `enable_organization = false`, set `management_account_id` in
  `env/accounts.hcl`, or the management account is not enrolled; the plan warns only when the
  member list is empty.
- Stack `audit/monitoring` skips a suspended Audit account: with the Audit account declared in an OU
  marked `ignore = true`, the unit no longer looks up the account or assumes its role.
- `docs/operations.md`: the Destroy block shows one sequence per `enable_deployment_account` value,
  so every line runs in its mode, and the section on switched-off modules lists the units that read
  the logging stack and stop with "detected no outputs" while it was never applied.
- `docs/getting-started.md`: step 7 of "Deployment account mode" names every expected plan change,
  the SSM parameter move, the Pipeline SCP and `TLZDeploymentRole`; step 8 creates the pipeline only.

## [0.5.30] - 2026-11-11

### Added

- Module `security-org-config` runs the finding consumers in the Audit account: the GuardDuty
  findings export, the Macie classification export, the Security Hub finding aggregator, the
  automation rules and the disabled controls of the delegated administrator, and it enrols the
  existing accounts as Security Hub members. Only there do export, rules and aggregation reach every
  member account's findings.
- The central log bucket and its key admit the GuardDuty and Macie exports of the Audit account
  (`finding_export_source_account_ids`, set by the logging stack once the Audit account resolves).
- Stack `stacks/audit/monitoring`: the GuardDuty and Security Hub EventBridge rules, the SNS topics
  and the findings dashboard in the Audit account; `audit_sns_email_targets` and `audit_sns_topics`
  set its targets, and the management lists apply when they are absent.
- Quarantine at OU level: `quarantine_ou_name` names a declared OU the quarantine SCP is attached to,
  and the output `quarantine_ou_id` hands its id on. The example declares the OU `Quarantine`.
- `accounts[].quarantined = true` creates a new account inside the quarantine OU, under the
  quarantine SCP from its first second, while its declared OU stays its deployment scope;
  `quarantined = false` moves it there. The plan names the quarantined accounts and warns when the
  access role is one the SCP does not exempt.
- Module `workload-networking` and stack `stacks/workload-dev/networking`: the security groups,
  target groups and internal load balancers a workload account must own itself, in the VPCs the
  management account shares with it (`workload_security_groups`, `workload_target_groups`,
  `workload_load_balancers`); `workload-compute` takes them from there, and both follow
  `enable_workload_compute`. The workload compute module refuses at plan a target group of another
  account, which AWS refused at apply before.
- `docs/getting-started.md` gains the section "Deployment account mode" with the order of the first
  apply and the destroy order per mode; `docs/architecture.md` gains "Credential chain": the four
  identities and which one each unit's provider and state backend use, for an operator and for the
  pipeline. `env/common.hcl.example` explains the switch and the profile the pipeline writes.

### Changed

- The finding consumers move to the Audit account: with `security_finding_consumers_in_audit`
  (`env/common.hcl`, default true) and an Audit account, the next apply destroys the GuardDuty
  export, the Macie export, the Security Hub aggregator and the automation rules in the management
  account and creates them in the Audit account. Set the key to false before upgrading to keep
  today's layout.
- Upgrade: during that apply the management account's own findings are unexported for the minutes
  between destroy and create; findings already exported stay in the bucket. Every address in
  `sns_email_targets` receives a second subscription confirmation from the Audit account's topics
  unless `audit_sns_email_targets` names other addresses. `docs/operations.md` describes the move,
  the migration and the rollback.
- The pipeline module takes the new required input `aws_profile` and requires the key `management`
  in `deployment_role_arns`; a caller outside the stacks must set both.
- Giving an existing security group rule or route a `name` changes its key, so the first plan after
  that replaces the entry once.
- With `enable_security = false`, the first plan removes Macie trusted access from the organization.

### Fixed

- The deployment account mode reaches its state and its roles: with `enable_deployment_account = true`
  every unit runs as `aws_profile` and its state backend assumes the deployment account's access role
  in the `assume_role` block Terraform accepts; the deployment-role unit no longer assumes the role it
  creates, the pipeline unit runs in the deployment account, and a bootstrap unit called under the
  wrong mode is refused.
- The pipeline has the profile its stacks name: the build steps of the CodePipeline variant and the
  command of the ECS variant write an `aws_profile` entry into the container that assumes the
  management deployment role before Terragrunt starts.
- `env/common.hcl.example` plans the organization unit: it ships `service_access_principals = []`
  with the delegated administrators as a commented example, and the VPC Block Public Access policy
  targets the Security, Infrastructure and Workloads OUs instead of account names.
- The accounts unit plans before the first apply: its first plan gets a placeholder id for every
  declared OU, and its deployment-account provider uses `aws_profile`. An account placed by an OU
  path (`Workloads/Dev`) or by OU id alone no longer stops `terragrunt run --all` while the
  configuration is parsed.
- The first `run --all -- apply` skips units whose dependency is switched off: the config recorders
  follow `enable_logging`, `audit/security-org-config` and Macie trusted access follow
  `enable_security`, and `management/cur` no longer reads the logging stack; before, these failed
  with "detected no outputs". `docs/operations.md` explains switching off.
- Networking no longer waits for the Config rules: in `terragrunt run --all`, networking, iam and the
  units after them start two levels earlier. Nothing in a deployed organization changes.
- The `Error creating` retry in `stacks/root.hcl` is removed; it matched no AWS provider error.
- The quick start and the guide set `TG_PROVIDER_CACHE=1`: one provider download per run.
- `End-User-Policy` lets a bounded role change role policies only on roles with the same boundary,
  and its role-creation deny accepts the boundary. Roles of `member-roles` reach accounts in nested
  OUs.
- SCP auto-revert undoes a detach only for policies the module manages, never for the quarantine
  SCP; `scp_revert_exempt_principal_arns` exempts your own role.
- SCPs may hold 10,240 characters, the AWS limit. The account-move function, which only logs events,
  no longer holds `organizations:MoveAccount`.
- Logging: the central bucket no longer logs into itself, which delivered nothing; the separate
  access logs bucket uses SSE-S3; the log bucket key admits the Macie export and CloudTrail Lake
  event data stores; the ELB log bucket admits load balancers of the organization only; an
  auto-created replica gets Object Lock when the central bucket has it. All of these change in
  place, nothing is replaced, except the central bucket's self-logging: with the default it is
  removed, and with the separate access logs bucket it moves in place.
- Networking: zone-scoped resolver rules take effect, each rule associated with the zone's VPCs;
  private subnets use the NAT gateway in their own zone; a second DNS firewall rule group on a VPC
  gets its own priority.
- Networking: IPAM-fed VPCs plan and apply; interface endpoint groups and peering routes read the
  allocated CIDR, and VPCs, subnets and IPv6 ranges wait for the pool's CIDR.
- Networking: an application load balancer without a security group and a Transit Gateway attachment
  without a subnet are refused at plan; the README usage example plans.
- Networking: an optional `name` on security group rules and routes keys them by name, so removing an
  earlier entry no longer replaces the later ones.
- `ignore = true` on an OU takes effect and covers every OU below it: an account declared there is
  created and kept but leaves `active_account_ids` and `active_account_ou_ids`, joins no
  `ou_deployments` membership, and its per-account units (`stacks/<account>/*`) are skipped without
  an account lookup, so no unit assumes a role the deny-all policy would refuse. The plan names such
  accounts as `suspended_account_names`; `docs/operations.md` describes how to move an account to
  `Suspended` and what to destroy first.
- The guide creates the AWS Config service-linked role before the recorders, and the
  management-account layout of the finding consumers is documented as seeing the management
  account's findings only.

## [0.5.29] - 2026-11-10

### Added

- A front page with a quick start, security considerations, cost notes and the module diagram, and a
  Makefile with the offline checks `init`, `fmt`, `validate`, `lint`, `scan` and `test`.
- The complete reader documentation: the guides under `docs/`, a README in every module and
  configuration folder, and the diagram images in `docs/diagrams/img/`.
- The `LICENSE` (MIT-0), `CODE_OF_CONDUCT.md` and `CONTRIBUTING.md` files.
- Module `member-roles` and stack `stacks/management/member-roles` (switch `enable_member_roles`):
  they create the roles whose `deployment_targets` name a member account, such as `Backup-Role`.
- A misspelt or unknown `source_identifier` in a framework overlay fails the offline tests.

### Changed

- SCP change detection runs in `us-east-1`, where AWS Organizations delivers its events, whatever
  region the organization stack uses; before, a stack in another region received no event.
- Account move automation runs in `us-east-1` for the same reason.
- Upgrade: outside `us-east-1` the first plan replaces both functions, and every address in
  `scp_revert_notification_emails` must confirm its subscription again before it gets alerts.
- Quarantine release is manual: `enable_quarantine_auto_detach` only sends the notification.
- The Security Hub baseline no longer suppresses Config.1, GuardDuty.1, SecurityHub.1, Macie.1,
  IAM.28 and EC2.7; IAM.28 shows failed in every member account until you disable that control.
- Config rules and conformance packs reach member accounts once the Audit account exists; the packs
  are organization conformance packs that honour exclusions and replace existing account-level packs.
- `env/common.hcl.example` sets `delete_default_vpc = false`, so the example leaves the rules of an
  account's default security group alone.
- The organization module's KMS keys keep their identity across the change to one key per region
  (`moved` blocks); the module README has an upgrade section.
- The configuration reference describes every setting, and `cur_config` names the report bucket.
- The diagrams are redrawn on the official AWS Architecture Icons.
- Modules, stacks, configurations and guides are in English throughout.

### Removed

- The quarantine auto-detach function, its settings `quarantine_auto_detach_dlq_name` and
  `quarantine_auto_detach_log_retention_days`, and its output `quarantine_auto_detach_lambda_arn`.
- The unread setting `deployment_account_email`.

### Fixed

- The organization-wide apply no longer fails in the Audit account and finds every account:
  cross-account account ID lookups read the home region, whatever region the AWS CLI uses.
- The logging stack stops without a Log-Archive account ID, and the OU deployment stacks refuse an
  empty set of active accounts, instead of applying without them.
- An adopted organization keeps policy types the landing zone does not manage: name them in
  `additional_enabled_policy_types` in `env/common.hcl`.
- The deployment account's pipeline roles can assume `TLZDeploymentRole` again.
- The data-perimeter resource control policy is no longer dropped silently: while
  `import_organization_id` or `log_archive_account_id` is unset, every plan warns and the output
  `rcp_documents_unresolved` names it.
- SCP auto-revert restores the content of the last apply, reports a change it cannot undo and skips
  `TLZDeploymentRole` and its own role; a target that leaves the allow list gets `FullAWSAccess` back.
- SNS topics fed by EventBridge receive their events: they use a customer-managed key that
  EventBridge may publish with.
- Pipeline, ecs variant: the Fargate trigger target carries a network configuration, so it applies.
- Pipeline, ecs variant: a task without a security group is refused at plan unless
  `ecs_use_default_security_group` acknowledges the VPC's default group.
- The security module's GuardDuty and Macie export rules for the central log bucket's lifecycle need
  `replace_central_log_bucket_lifecycle = true`, so the bucket has one owner.
- Log deliveries reach the encrypted buckets: the keys and the central bucket policy grant
  `delivery.logs`, the ELB log bucket uses SSE-S3, and the EBS default key grants Auto Scaling.
- `iam_users`: the password secret holds the password that signs in, and `auto_generate_password`
  with `disable_console_access` is refused.
- Networking: a cross-account `route53_zones` association is refused at plan instead of failing at
  apply.
- The cmmc overlay names `INSTANCES_IN_VPC`, the real identifier of ec2-instances-in-vpc.
- `make lint` runs tflint in every module and customization directory.
- Guides and READMEs no longer claim more than the code does about the default VPC, the central log
  bucket's account, Config rule coverage, `Backup-Role`, retention prefixes and firewall priorities.

### Security

- `base-guardrails-1` denies setting the tag `ManagedBy=TLZ` to every principal except the exempt
  landing-zone roles, because Security Hub suppression rules trust that tag.
- `ProtectIAMRoles` also protects `TLZDeploymentRole`, the four pipeline role names and
  `OrganizationAccountAccessRole`, so a member account cannot claim a guardrail exemption name.
- Pipeline: `branch_name` and `repository_name` refuse `*` and `?`, which would widen the OIDC
  trust of the external CI role.
- Networking: an ingress rule open to every port from the internet needs
  `acknowledge_world_open_all_protocols` in more forms (ports 0-65535 or 1-65535, sources /0 or /1).
- Security Hub no longer hides IAM.1 and SSM.1 findings.
- The Managed AD secret key is bound to its own account and region.

## [0.5.28] - 2026-11-09

### Fixed

- Destroy on the S3 backend keeps the state bucket and lock table until the end:
  `docs/getting-started.md` and `docs/operations.md` exclude both bootstrap units from the run and
  destroy them last, the management bootstrap last of all.
- The single-pass apply line of `docs/getting-started.md` reads
  `(cd stacks && terragrunt run --all -- apply)`.

## [0.5.27] - 2026-11-05

### Fixed

- The quick start runs plan and apply in subshells, so you stay in the repository root and the
  commands of `docs/getting-started.md` work from there.
- `docs/getting-started.md`: the single-pass apply runs in `stacks`, and the Config recorder check
  names the management account, whose recorder it lists.
