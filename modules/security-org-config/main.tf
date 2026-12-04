# Security Org Config module — runs in the Audit account (delegated admin)
#
# Configures org-wide security service enablement:
# - GuardDuty org config + detector with all features
# - Security Hub org config
# - Macie session (conditional on !is_eusc)
# - Detective graph with member auto-enable (conditional on !is_eusc)
# - The finding consumers of the administrator (consumers.tf): GuardDuty
#   findings export, Macie classification export, Security Hub finding
#   aggregator, automation rules, member enrolment and disabled controls.
#   AWS ties each of them to the administrator account — only there do they
#   reach the members' findings.
#
# The delegated-admin DESIGNATIONS (GuardDuty, Security Hub, Macie, Detective)
# are made by modules/security from the management account — the only account
# whose EnableOrganizationAdminAccount calls AWS accepts.

# --- Partition Detection ---
data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  arn_prefix = "arn:${local.partition}"
  account_id = data.aws_caller_identity.current.account_id

  # EU Sovereign Cloud detection — the same derivation modules/security uses:
  # the detected partition decides on its own, so a stack that does not pass
  # the boolean still gets the EUSC behaviour (docs/multi-partition.md).
  # var.is_eusc stays in the expression so an explicit input keeps working.
  is_eusc = var.is_eusc || local.partition == "aws-eusc"
}

# =============================================================================
# GuardDuty — Detector + Org Configuration
# =============================================================================
# The designation made by modules/security enables GuardDuty in this account
# on its own: the moment the management account names it organization
# administrator, AWS creates a detector here, and a CreateDetector that follows
# is refused ("a detector already exists for the current account"). With
# adopt_existing_guardduty_detector the module reads that detector — the
# account's single one — and attaches the features, the organization
# configuration, the members and the export to it; the data source has no id
# argument, so it fails the plan when no detector exists. Off (the default), the
# detector is created as before. The detector's own settings (enable, the
# publishing frequency) are managed only on the created one; the check at the
# end of this block reports an adopted detector whose frequency differs.

data "aws_guardduty_detector" "existing" {
  count = var.enable_guardduty && var.adopt_existing_guardduty_detector ? 1 : 0
}

resource "aws_guardduty_detector" "this" {
  count = var.enable_guardduty && !var.adopt_existing_guardduty_detector ? 1 : 0

  enable = true

  # The administrator's frequency is the one AWS applies to the members'
  # EventBridge notifications and to the export; null keeps the provider
  # default (SIX_HOURS), so a deployment without an export plans no change.
  finding_publishing_frequency = var.guardduty_export_frequency
}

locals {
  # The detector everything below attaches to: the adopted one or the created
  # one; null while GuardDuty is off (nothing below is planned then).
  guardduty_detector_id = var.adopt_existing_guardduty_detector ? one(data.aws_guardduty_detector.existing[*].id) : one(aws_guardduty_detector.this[*].id)
}

check "adopted_guardduty_detector_frequency" {
  assert {
    condition = !(
      var.enable_guardduty && var.adopt_existing_guardduty_detector && var.guardduty_export_frequency != null
      && one(data.aws_guardduty_detector.existing[*].finding_publishing_frequency) != var.guardduty_export_frequency
    )
    error_message = "guardduty_export_frequency is ${coalesce(var.guardduty_export_frequency, "unset")} but the adopted detector publishes every ${coalesce(one(data.aws_guardduty_detector.existing[*].finding_publishing_frequency), "unknown")}. The module does not manage the settings of a detector it did not create: change the frequency in the GuardDuty settings of this account, or import the detector into aws_guardduty_detector.this[0] and set adopt_existing_guardduty_detector = false."
  }
}

resource "aws_guardduty_detector_feature" "s3_protection" {
  count = var.enable_guardduty ? 1 : 0

  detector_id = local.guardduty_detector_id
  name        = "S3_DATA_EVENTS"
  status      = var.guardduty_features.s3_protection ? "ENABLED" : "DISABLED"
}

resource "aws_guardduty_detector_feature" "eks_audit_logs" {
  count = var.enable_guardduty ? 1 : 0

  detector_id = local.guardduty_detector_id
  name        = "EKS_AUDIT_LOGS"
  status      = var.guardduty_features.eks_audit_logs ? "ENABLED" : "DISABLED"
}

resource "aws_guardduty_detector_feature" "eks_runtime_monitoring" {
  count = var.enable_guardduty ? 1 : 0

  detector_id = local.guardduty_detector_id
  name        = "EKS_RUNTIME_MONITORING"
  status      = var.guardduty_features.eks_runtime_monitoring ? "ENABLED" : "DISABLED"

  additional_configuration {
    name   = "EKS_ADDON_MANAGEMENT"
    status = var.guardduty_features.eks_manage_agent ? "ENABLED" : "DISABLED"
  }
}

resource "aws_guardduty_detector_feature" "ebs_malware_protection" {
  count = var.enable_guardduty ? 1 : 0

  detector_id = local.guardduty_detector_id
  name        = "EBS_MALWARE_PROTECTION"
  status      = var.guardduty_features.ebs_malware_protection ? "ENABLED" : "DISABLED"
}

resource "aws_guardduty_detector_feature" "rds_protection" {
  count = var.enable_guardduty ? 1 : 0

  detector_id = local.guardduty_detector_id
  name        = "RDS_LOGIN_EVENTS"
  status      = var.guardduty_features.rds_protection ? "ENABLED" : "DISABLED"

  # With login events enabled AWS reports a sub-configuration RDS_DATA_RISK as
  # ENABLED. The provider pinned by the lock file (6.62.0) accepts only
  # EKS_ADDON_MANAGEMENT, ECS_FARGATE_AGENT_MANAGEMENT and EC2_AGENT_MANAGEMENT
  # as additional_configuration names, so the block cannot be declared, and
  # without it every plan removes the sub-configuration while the apply changes
  # nothing (AWS keeps it enabled). The sub-configuration is left to AWS until
  # a provider that knows the name is pinned; then it is declared here and this
  # exception removed.
  lifecycle {
    ignore_changes = [additional_configuration]
  }
}

resource "aws_guardduty_detector_feature" "lambda_protection" {
  count = var.enable_guardduty ? 1 : 0

  detector_id = local.guardduty_detector_id
  name        = "LAMBDA_NETWORK_LOGS"
  status      = var.guardduty_features.lambda_protection ? "ENABLED" : "DISABLED"
}

resource "aws_guardduty_organization_configuration" "this" {
  count = var.enable_guardduty ? 1 : 0

  # ALL: every account of the organization gets GuardDuty. NONE only with
  # selective coverage (local.guardduty_selective, below): AWS then enables
  # GuardDuty in no account on its own, and the aws_guardduty_member resources
  # enable it in the listed ones. Going from ALL to NONE disables nothing in
  # the accounts that already have it (UpdateOrganizationConfiguration).
  auto_enable_organization_members = local.guardduty_selective ? "NONE" : "ALL"
  detector_id                      = local.guardduty_detector_id

  # No datasources block: the detector above is configured through
  # the FEATURES API (aws_guardduty_detector_feature), and the legacy
  # dataSources parameter of UpdateOrganizationConfiguration is deprecated —
  # on a feature-based organization the call is rejected or the block is
  # ignored, and it only ever covered three of the six features (S3, EKS audit
  # logs, EBS malware), so members never got RDS, Lambda or EKS runtime
  # auto-enabled. The per-feature resources below carry every toggle of
  # var.guardduty_features to the members. The attribute stays computed in the
  # provider, so dropping the block changes nothing on this resource.

  depends_on = [
    aws_guardduty_detector_feature.s3_protection,
    aws_guardduty_detector_feature.eks_audit_logs,
    aws_guardduty_detector_feature.eks_runtime_monitoring,
    aws_guardduty_detector_feature.ebs_malware_protection,
    aws_guardduty_detector_feature.rds_protection,
    aws_guardduty_detector_feature.lambda_protection,
  ]
}

# --- Org-wide feature auto-enablement, one resource per detector feature ---
# auto_enable follows the member auto-enablement above: a feature the
# configuration switches on is enabled for every member (with selective
# coverage: for the members created below), a switched-off feature for none.
# NONE (not a missing resource) so that turning a feature off also reaches the
# members instead of leaving the last setting in place.

locals {
  guardduty_org_features = {
    S3_DATA_EVENTS         = var.guardduty_features.s3_protection
    EKS_AUDIT_LOGS         = var.guardduty_features.eks_audit_logs
    EBS_MALWARE_PROTECTION = var.guardduty_features.ebs_malware_protection
    RDS_LOGIN_EVENTS       = var.guardduty_features.rds_protection
    LAMBDA_NETWORK_LOGS    = var.guardduty_features.lambda_protection
  }
}

resource "aws_guardduty_organization_configuration_feature" "this" {
  for_each = var.enable_guardduty ? local.guardduty_org_features : {}

  detector_id = local.guardduty_detector_id
  name        = each.key
  auto_enable = each.value ? "ALL" : "NONE"

  # With RDS login events auto-enabled AWS reports a sub-configuration
  # RDS_DATA_RISK (auto_enable NONE) on RDS_LOGIN_EVENTS. The provider pinned by
  # the lock file (6.62.0) accepts only EKS_ADDON_MANAGEMENT,
  # ECS_FARGATE_AGENT_MANAGEMENT and EC2_AGENT_MANAGEMENT as
  # additional_configuration names, so the block cannot be declared — and for
  # this resource type a missing block forces a REPLACEMENT on every plan, which
  # destroys and re-creates the organization-level auto-enable each apply. None
  # of the features above declares an additional configuration, so ignoring the
  # block hides nothing this module sets; the detector feature rds_protection
  # carries the same exception. Declare RDS_DATA_RISK and remove this once a
  # provider that knows the name is pinned (6.72.0 and later).
  lifecycle {
    ignore_changes = [additional_configuration]
  }

  depends_on = [aws_guardduty_organization_configuration.this]
}

# EKS runtime monitoring carries the agent-management add-on as additional
# configuration, mirroring aws_guardduty_detector_feature.eks_runtime_monitoring.
resource "aws_guardduty_organization_configuration_feature" "eks_runtime_monitoring" {
  count = var.enable_guardduty ? 1 : 0

  detector_id = local.guardduty_detector_id
  name        = "EKS_RUNTIME_MONITORING"
  auto_enable = var.guardduty_features.eks_runtime_monitoring ? "ALL" : "NONE"

  additional_configuration {
    name        = "EKS_ADDON_MANAGEMENT"
    auto_enable = var.guardduty_features.eks_manage_agent ? "ALL" : "NONE"
  }

  depends_on = [aws_guardduty_organization_configuration.this]
}

# =============================================================================
# GuardDuty — selective coverage (selective_coverage_enabled)
# =============================================================================
# With the switch on and a non-empty guardduty_deployment_targets, GuardDuty
# runs only in the listed accounts: the organization configuration above stops
# auto-enabling members (NONE) and one aws_guardduty_member per resolved
# account enables GuardDuty there (CreateMembers from the administrator). The
# targets resolve from this account: as the delegated GuardDuty administrator
# it holds Organizations' read-only grant (DescribeAccount, ListParents,
# ListAccountsForParent, ListOrganizationalUnitsForParent), so an account id
# is read with aws_organizations_account (its e-mail, which CreateMembers
# requires) and an OU or root id with
# aws_organizations_organizational_unit_descendant_accounts (every account at
# or below it). Switch off, or an empty list: no read, no member, ALL above.

locals {
  guardduty_selective = var.enable_guardduty && var.selective_coverage_enabled && length(var.guardduty_deployment_targets) > 0

  guardduty_target_account_ids = [for t in var.guardduty_deployment_targets : t if can(regex("^[0-9]{12}$", t))]
  guardduty_target_parent_ids  = [for t in var.guardduty_deployment_targets : t if !can(regex("^[0-9]{12}$", t))]
}

data "aws_organizations_account" "guardduty_targets" {
  for_each = local.guardduty_selective ? toset(local.guardduty_target_account_ids) : toset([])

  account_id = each.key
}

data "aws_organizations_organizational_unit_descendant_accounts" "guardduty_targets" {
  for_each = local.guardduty_selective ? toset(local.guardduty_target_parent_ids) : toset([])

  parent_id = each.key
}

locals {
  # Account id => e-mail. A listed account and the accounts below a listed OU
  # or root are taken only while their Organizations state is ACTIVE (a
  # suspended or closing account gets no member, which CreateMembers would
  # refuse, and joins once it is active again). The grouping form (...)
  # absorbs an account that lies below two listed OUs. The administrator is
  # never its own member: its own detector stands above.
  #
  # The map is derived from the two data sources only while selective coverage
  # is on. `terraform import` evaluates a data source that has count or
  # for_each and no instance in the state as wholly unknown, and an unknown
  # for_each refuses the import of EVERY resource of the module — so without
  # the switch the map is the literal empty map, and an import into this
  # module (the detector, the hub) goes through. With the switch on, an import
  # works once the data sources have been read by an apply; before that first
  # apply the keys below a listed OU are unknown and the import is refused.
  guardduty_member_emails = local.guardduty_selective ? {
    for id, emails in merge(
      { for id, account in data.aws_organizations_account.guardduty_targets : id => [account.email] if account.state == "ACTIVE" },
      {
        for account in flatten([for d in data.aws_organizations_organizational_unit_descendant_accounts.guardduty_targets : d.accounts]) :
        account.id => account.email... if account.state == "ACTIVE"
      },
    ) : id => emails[0] if id != local.account_id
  } : {}
}

resource "aws_guardduty_member" "this" {
  for_each = local.guardduty_member_emails

  account_id  = each.key
  detector_id = local.guardduty_detector_id
  email       = each.value
  # The organization form: no invitation, the account is enabled directly.
  invite = false

  lifecycle {
    # The provider reads invite back as true whenever the member's relationship
    # status is Enabled — the status of every organization member once
    # GuardDuty runs there — and would then call DisassociateMembers on the
    # next apply to match the false above. The association is managed by
    # create and destroy only.
    ignore_changes = [invite]
  }

  depends_on = [aws_guardduty_organization_configuration.this]
}

# =============================================================================
# Security Hub — Org Configuration
# =============================================================================
# As for GuardDuty, the designation by modules/security enables Security Hub in
# this account at once, and an EnableSecurityHub that follows is refused
# ("Account is already subscribed to Security Hub"). With
# adopt_existing_security_hub the subscription is not created; the organization
# configuration, the standards and the consumers below are configured on the
# hub that exists. No data source reads a hub, so the switch asserts its
# presence; which standards the designation subscribed stays unread.

resource "aws_securityhub_account" "this" {
  count = var.enable_security_hub && !var.adopt_existing_security_hub ? 1 : 0

  enable_default_standards = false
}

resource "aws_securityhub_organization_configuration" "this" {
  count = var.enable_security_hub ? 1 : 0

  auto_enable = true

  depends_on = [aws_securityhub_account.this]
}

# --- Security Hub Standards in the delegated admin account ---
# Subscribes the standards the configuration selects. The form follows the
# sister implementation in modules/security/securityhub.tf: entries may be plain
# ARN suffix strings or objects with arn_suffix and enabled, and a disabled
# entry is documentation only.

locals {
  normalized_security_hub_standards = [
    for s in var.security_hub_standards : {
      arn_suffix = can(s.arn_suffix) ? tostring(s.arn_suffix) : tostring(s)
      enabled    = can(s.enabled) ? tobool(s.enabled) : true
    }
  ]

  # Keyed by arn_suffix for for_each (same form as
  # modules/security/securityhub.tf): removing or disabling one standard does
  # not shift the remaining org-wide subscriptions, as a count index would
  # (destroy/create with a coverage gap in between) — with the delegated admin
  # scope the gap would span every member account.
  enabled_security_hub_standards = var.enable_security_hub ? {
    for s in local.normalized_security_hub_standards : s.arn_suffix => s if s.enabled
  } : {}
}

resource "aws_securityhub_standards_subscription" "this" {
  for_each = local.enabled_security_hub_standards

  standards_arn = "${local.arn_prefix}:securityhub:${local.region}::standards/${each.key}"

  # On a hub enabled moments earlier (here: by the administrator designation)
  # a standard stays PENDING for longer than the provider's default wait of
  # 3 minutes (measured on a fresh deployment: READY within 4 minutes of
  # EnableSecurityHub, the 3-minute wait already expired and the subscription
  # tainted). The timeout is held in the private state of the resource, so
  # adding it plans no change.
  timeouts {
    create = "15m"
  }

  depends_on = [aws_securityhub_account.this]
}

# The switch from count to for_each moves the resource addresses. The moved
# blocks map the count indices of the DEFAULT DELIVERY ORDER — all four
# standards enabled, sorted lexicographically by arn_suffix — onto the new
# keys. Deployments whose enabled-standard list orders differently (for
# example compliance_frameworks = ["nist-800-53"] without a cis-3.0
# framework puts nist at index 2) do NOT migrate cleanly: a moved target
# absent from for_each is destroyed and recreated, exactly as it would be
# without the block, so the blocks cannot make it worse — but such
# deployments need `terraform state mv` BEFORE upgrading. See the
# "Security Hub standards subscriptions" migration section in
# docs/operations.md. Both modules subscribe the same loader-merged list,
# so the index order matches modules/security/securityhub.tf. An index a
# deployment never had is ignored by Terraform.
moved {
  from = aws_securityhub_standards_subscription.this[0]
  to   = aws_securityhub_standards_subscription.this["aws-foundational-security-best-practices/v/1.0.0"]
}

moved {
  from = aws_securityhub_standards_subscription.this[1]
  to   = aws_securityhub_standards_subscription.this["cis-aws-foundations-benchmark/v/1.4.0"]
}

moved {
  from = aws_securityhub_standards_subscription.this[2]
  to   = aws_securityhub_standards_subscription.this["cis-aws-foundations-benchmark/v/3.0.0"]
}

moved {
  from = aws_securityhub_standards_subscription.this[3]
  to   = aws_securityhub_standards_subscription.this["nist-800-53/v/5.0.0"]
}

# =============================================================================
# Macie — session in the Audit account (conditional on !is_eusc)
# =============================================================================
# The org-admin DESIGNATION is not made here: Macie's
# EnableOrganizationAdminAccount may only be called by the organization
# management account, and the management account may not designate itself —
# from the Audit account the call is refused, from the management account it
# would name the wrong account. modules/security (macie.tf,
# aws_macie2_organization_admin_account) designates the Audit account from the
# management stack; this module owns what the delegated admin configures. The
# removed block drops a stale state entry without calling the API — a
# DisableOrganizationAdminAccount from this account would be refused the same
# way, and from the wrong account it would strip the org's designation.

resource "aws_macie2_account" "this" {
  count = var.enable_macie && !local.is_eusc ? 1 : 0
}

removed {
  from = aws_macie2_organization_admin_account.this

  lifecycle {
    destroy = false
  }
}

# =============================================================================
# Detective — graph and member auto-enable (conditional on !is_eusc)
# =============================================================================
# Detective is not available in the aws-eusc partition (AWS Services by Region,
# eusc-de-east-1). Same gate as the Macie resources above; the check below
# reports the skip for deployments that run only this module (the sister check
# in modules/security covers that stack).
#
# As for Macie, the org-admin designation is NOT made here: Detective's
# EnableOrganizationAdminAccount "can only be called by the organization
# management account" (API reference), and the management account cannot be
# the delegated administrator. modules/security (detective.tf,
# aws_detective_organization_admin_account) designates the Audit account; this
# module manages the graph and the member auto-enable of the designated admin.

resource "aws_detective_graph" "this" {
  count = var.enable_detective && !local.is_eusc ? 1 : 0
}

removed {
  from = aws_detective_organization_admin_account.this

  lifecycle {
    destroy = false
  }
}

resource "aws_detective_organization_configuration" "this" {
  count = var.enable_detective && !local.is_eusc ? 1 : 0

  auto_enable = true
  graph_arn   = aws_detective_graph.this[0].graph_arn
}

# Without this check the skip would be silent for a deployment that enables
# Detective only through this module: enable_detective = true would look like
# it took effect. The check warns instead of failing, because skipping an
# unavailable service is the intended behaviour and must not block the plan
# (same convention as modules/security).
check "detective_partition_availability" {
  assert {
    condition     = !(var.enable_detective && local.is_eusc)
    error_message = "enable_detective is true but Detective is not available in the aws-eusc partition. All Detective resources are skipped in this deployment. Set enable_detective = false to suppress this warning."
  }
}

# =============================================================================
# guardduty_deployment_targets without selective_coverage_enabled warning
# =============================================================================
# A non-empty list without the switch has no effect: GuardDuty stays enabled
# for every account (ALL). Reported, not failed, so that a deployment which
# carries the list from before the switch existed keeps planning unchanged.

check "guardduty_deployment_targets_warning" {
  assert {
    condition     = var.selective_coverage_enabled || length(var.guardduty_deployment_targets) == 0
    error_message = "guardduty_deployment_targets is non-empty [${join(", ", var.guardduty_deployment_targets)}] but selective_coverage_enabled is false, so the list has no effect: GuardDuty stays enabled for every account of the organization (ALL). Set selective_coverage_enabled = true to enable GuardDuty only in the listed accounts and in the accounts below the listed OUs and roots, or empty the list."
  }
}
