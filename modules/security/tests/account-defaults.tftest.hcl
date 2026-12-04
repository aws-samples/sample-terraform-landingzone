# =============================================================================
# Security Module Tests — account-level defaults (account-defaults.tf)
# =============================================================================
# Coverage:
#   - account_defaults at its default plans none of the three regional settings
#   - each switch on plans exactly its own resource and leaves the other two out
#   - the VPC Block Public Access mode is validated at plan time
#
mock_provider "aws" {
  override_data {
    target = data.aws_partition.current
    values = {
      partition  = "aws"
      dns_suffix = "amazonaws.com"
    }
  }

  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "123456789012"
    }
  }

  override_data {
    target = data.aws_region.current
    values = {
      region = "eu-central-1"
    }
  }

  # aws_kms_key validates its policy as JSON, so the generated key policy needs
  # a syntactically valid document instead of a random mock value.
  override_data {
    target = data.aws_iam_policy_document.ebs_default_key_policy
    values = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

mock_provider "time" {}

mock_provider "archive" {}

# -----------------------------------------------------------------------------
# Default: every switch off → none of the three account settings is managed
# -----------------------------------------------------------------------------
run "regression_account_defaults_default_plans_nothing" {
  command = plan

  variables {
    audit_account_id            = "222222222222"
    root_credentials_management = false
    allow_root_sessions         = false
  }

  assert {
    condition = alltrue([
      length(aws_ec2_instance_metadata_defaults.this) == 0,
      length(aws_ec2_image_block_public_access.this) == 0,
      length(aws_vpc_block_public_access_options.this) == 0,
    ])
    error_message = "With account_defaults at its default the module must manage none of the three regional account settings — the plan of every existing deployment."
  }
}

# -----------------------------------------------------------------------------
# IMDSv2 default on → one aws_ec2_instance_metadata_defaults, nothing else
# -----------------------------------------------------------------------------
run "account_defaults_imdsv2_required_plans_the_metadata_default" {
  command = plan

  variables {
    audit_account_id            = "222222222222"
    root_credentials_management = false
    allow_root_sessions         = false
    account_defaults = {
      imdsv2_required = true
    }
  }

  assert {
    condition     = length(aws_ec2_instance_metadata_defaults.this) == 1 && aws_ec2_instance_metadata_defaults.this[0].http_tokens == "required"
    error_message = "imdsv2_required must plan one instance metadata default with http_tokens = required."
  }

  assert {
    condition = alltrue([
      length(aws_ec2_image_block_public_access.this) == 0,
      length(aws_vpc_block_public_access_options.this) == 0,
    ])
    error_message = "imdsv2_required alone must leave the AMI block and VPC Block Public Access unmanaged."
  }
}

# -----------------------------------------------------------------------------
# AMI block public access on → one aws_ec2_image_block_public_access
# -----------------------------------------------------------------------------
run "account_defaults_ami_block_plans_the_block" {
  command = plan

  variables {
    audit_account_id            = "222222222222"
    root_credentials_management = false
    allow_root_sessions         = false
    account_defaults = {
      ami_block_public_access = true
    }
  }

  assert {
    condition     = length(aws_ec2_image_block_public_access.this) == 1 && aws_ec2_image_block_public_access.this[0].state == "block-new-sharing"
    error_message = "ami_block_public_access must plan one AMI block with state = block-new-sharing."
  }

  assert {
    condition = alltrue([
      length(aws_ec2_instance_metadata_defaults.this) == 0,
      length(aws_vpc_block_public_access_options.this) == 0,
    ])
    error_message = "ami_block_public_access alone must leave the metadata default and VPC Block Public Access unmanaged."
  }
}

# -----------------------------------------------------------------------------
# VPC Block Public Access on → one aws_vpc_block_public_access_options in the
# requested mode
# -----------------------------------------------------------------------------
run "account_defaults_vpc_block_plans_the_options" {
  command = plan

  variables {
    audit_account_id            = "222222222222"
    root_credentials_management = false
    allow_root_sessions         = false
    account_defaults = {
      vpc_block_public_access = {
        enabled = true
        mode    = "block-ingress"
      }
    }
  }

  assert {
    condition     = length(aws_vpc_block_public_access_options.this) == 1 && aws_vpc_block_public_access_options.this[0].internet_gateway_block_mode == "block-ingress"
    error_message = "vpc_block_public_access.enabled must plan one VPC Block Public Access option in the requested mode."
  }

  assert {
    condition = alltrue([
      length(aws_ec2_instance_metadata_defaults.this) == 0,
      length(aws_ec2_image_block_public_access.this) == 0,
    ])
    error_message = "vpc_block_public_access alone must leave the metadata default and the AMI block unmanaged."
  }
}

# -----------------------------------------------------------------------------
# VPC Block Public Access mode outside block-bidirectional / block-ingress is
# refused at plan time
# -----------------------------------------------------------------------------
run "account_defaults_invalid_vpc_block_mode_rejected" {
  command = plan

  variables {
    audit_account_id            = "222222222222"
    root_credentials_management = false
    allow_root_sessions         = false
    account_defaults = {
      vpc_block_public_access = {
        enabled = true
        mode    = "off"
      }
    }
  }

  expect_failures = [
    var.account_defaults,
  ]
}
