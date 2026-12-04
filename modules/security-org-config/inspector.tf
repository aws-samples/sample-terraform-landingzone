# =============================================================================
# Inspector — scan types of the administrator and organization auto-enable
# =============================================================================
# As for Detective (main.tf), the delegated-admin designation is NOT made
# here: Inspector's EnableDelegatedAdminAccount is accepted only from the
# organization management account, so modules/security (inspector.tf)
# designates this account. This module runs as the designated administrator:
# the enabler switches the chosen scan types on in this account, and the
# organization configuration auto-enables the same types for the accounts
# that join the organization afterwards. Accounts already in the organization
# keep their own Inspector state; the module associates none of them.
# Inspector bills per scanned resource, so both resources exist only while
# enable_inspector is true (an empty plan otherwise).

locals {
  inspector_resource_types = [
    for name, type in {
      ec2         = "EC2"
      ecr         = "ECR"
      lambda      = "LAMBDA"
      lambda_code = "LAMBDA_CODE"
    } : type if var.inspector_scan_types[name]
  ]
}

resource "aws_inspector2_enabler" "this" {
  count = var.enable_inspector ? 1 : 0

  account_ids    = [local.account_id]
  resource_types = local.inspector_resource_types
}

resource "aws_inspector2_organization_configuration" "this" {
  count = var.enable_inspector ? 1 : 0

  auto_enable {
    ec2         = var.inspector_scan_types.ec2
    ecr         = var.inspector_scan_types.ecr
    lambda      = var.inspector_scan_types.lambda
    lambda_code = var.inspector_scan_types.lambda_code
  }

  # UpdateOrganizationConfiguration is accepted only once Inspector runs in
  # the administrator account.
  depends_on = [aws_inspector2_enabler.this]
}
