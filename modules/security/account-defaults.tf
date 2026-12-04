# =============================================================================
# Account-level defaults of the current region
# =============================================================================
# Three regional account settings, one resource per switch of
# var.account_defaults. Every switch is off by default and creates nothing.
# The module runs per account in one region (data.aws_region.current), so
# each resource covers that region of that account; a second region needs a
# second deployment of the module.

# New instances launched without explicit metadata options get IMDSv2 only.
# The other three metadata defaults stay at no-preference. Destroying the
# resource (switch off) resets every metadata default to no-preference.
resource "aws_ec2_instance_metadata_defaults" "this" {
  count       = var.account_defaults.imdsv2_required ? 1 : 0
  http_tokens = "required"
}

# Blocks NEW public sharing of AMIs in this region. AMIs that are already
# public stay public. Destroying the resource (switch off) does not lift the
# block: the provider only drops it from state, and AWS keeps the setting
# until `aws ec2 disable-image-block-public-access` runs in the region.
resource "aws_ec2_image_block_public_access" "this" {
  count = var.account_defaults.ami_block_public_access ? 1 : 0
  state = "block-new-sharing"
}

# VPC Block Public Access for every VPC of this region without an exclusion.
# Destroying the resource (switch off) sets the mode back to off.
resource "aws_vpc_block_public_access_options" "this" {
  count                       = var.account_defaults.vpc_block_public_access.enabled ? 1 : 0
  internet_gateway_block_mode = var.account_defaults.vpc_block_public_access.mode
}
