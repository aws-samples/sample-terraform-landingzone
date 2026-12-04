# =============================================================================
# Inspector — delegated administrator designation
# =============================================================================
# Same shape as the Detective designation (detective.tf): the Organizations
# registration first, then the service's own designation. Inspector reads its
# administrator from EnableDelegatedAdminAccount, which AWS accepts only from
# the organization management account; what the administrator then enables
# (the scan types in its own account, the organization auto-enable) is owned
# by modules/security-org-config, which runs as the designated account.
#
# Trusted access for inspector2.<dns suffix> is NOT derived from this toggle:
# the organization owns the complete trusted-access list, so the operator adds
# the principal to additional_aws_service_access_principals before enabling.
# Without it RegisterDelegatedAdministrator is refused
# (ConstraintViolationException). Same audit_account_id guard as every
# registration in this module. A designation made out-of-band is adopted with
#   terraform import 'aws_inspector2_delegated_admin_account.this[0]' <audit-account-id>

resource "aws_organizations_delegated_administrator" "inspector" {
  count = var.enable_inspector && var.audit_account_id != "" ? 1 : 0

  account_id        = var.audit_account_id
  service_principal = "inspector2.${local.dns_suffix}"
}

resource "aws_inspector2_delegated_admin_account" "this" {
  count = var.enable_inspector && var.audit_account_id != "" ? 1 : 0

  account_id = var.audit_account_id

  depends_on = [aws_organizations_delegated_administrator.inspector]
}
