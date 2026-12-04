# =============================================================================
# Security Module Tests — resource policy evaluator (resource-policy-enforcement.tf)
# =============================================================================
# Coverage:
#   - resource_policy_enforcement_evaluator defaults to "external": no function
#     is planned, the rules exist only with resource_policy_enforcement_lambda_arn
#   - "shipped" plans the module's own function, role, log group and
#     invoke permission, and the Config rules use that function
#   - "shipped" together with resource_policy_enforcement_lambda_arn, an
#     unknown evaluator value, a resource type the shipped function does not
#     read, and a template without Sids or without an organization id are
#     rejected at plan time
#   - "shipped" without an enabled entry plans nothing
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

variables {
  audit_account_id            = "111122223333"
  root_credentials_management = false
  allow_root_sessions         = false

  # A baseline template as the shipped function expects it: every statement
  # carries a Sid and the organization is named through aws:PrincipalOrgID.
  s3_template = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"DenyOutsideOrganization\",\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Resource\":\"*\",\"Condition\":{\"StringNotEquals\":{\"aws:PrincipalOrgID\":\"o-xxxxxxxxxx\"}}}]}"
}

# -----------------------------------------------------------------------------
# Default: external evaluator, no entries → nothing of the shipped function
# -----------------------------------------------------------------------------
run "regression_resource_policy_evaluator_default_plans_nothing_new" {
  command = plan

  assert {
    condition     = var.resource_policy_enforcement_evaluator == "external"
    error_message = "The evaluator default must be external, which keeps the plan of every existing deployment."
  }

  assert {
    condition = (
      length(aws_lambda_function.resource_policy_evaluator) == 0 &&
      length(aws_iam_role.resource_policy_evaluator) == 0 &&
      length(aws_iam_role_policy.resource_policy_evaluator) == 0 &&
      length(aws_cloudwatch_log_group.resource_policy_evaluator) == 0 &&
      length(aws_lambda_permission.resource_policy_evaluator_config) == 0 &&
      length(data.archive_file.resource_policy_evaluator) == 0 &&
      length(aws_kms_key.security_lambda_logs) == 0
    )
    error_message = "With the default evaluator no shipped-function resource may be planned."
  }
}

# -----------------------------------------------------------------------------
# External with an ARN: today's plan, byte for byte
# -----------------------------------------------------------------------------
run "regression_resource_policy_external_keeps_todays_plan" {
  command = plan

  variables {
    resource_policy_enforcement_lambda_arn = "arn:aws:lambda:eu-central-1:123456789012:function:my-own-evaluator"
    resource_policy_enforcement = [
      {
        resource_type   = "AWS::S3::Bucket"
        policy_template = var.s3_template
      }
    ]
  }

  assert {
    condition     = aws_config_organization_custom_rule.resource_policy["AWS::S3::Bucket"].lambda_function_arn == "arn:aws:lambda:eu-central-1:123456789012:function:my-own-evaluator"
    error_message = "With the external evaluator the rule must use the supplied ARN."
  }

  assert {
    condition     = length(aws_lambda_function.resource_policy_evaluator) == 0 && length(aws_iam_role.resource_policy_evaluator) == 0
    error_message = "The external evaluator must not plan the shipped function."
  }
}

# -----------------------------------------------------------------------------
# Shipped: function, role, log group, permission; rule and remediation planned
# -----------------------------------------------------------------------------
run "resource_policy_shipped_plans_function_role_and_rule" {
  command = plan

  variables {
    resource_policy_enforcement_evaluator = "shipped"
    resource_policy_enforcement = [
      {
        resource_type      = "AWS::S3::Bucket"
        policy_template    = var.s3_template
        remediation_action = "tlz-resource-policy-enforcement"
      },
      {
        resource_type   = "AWS::KMS::Key"
        policy_template = var.s3_template
        enabled         = false
      }
    ]
  }

  assert {
    condition = (
      length(aws_lambda_function.resource_policy_evaluator) == 1 &&
      length(aws_iam_role.resource_policy_evaluator) == 1 &&
      length(aws_iam_role_policy.resource_policy_evaluator) == 1 &&
      length(aws_cloudwatch_log_group.resource_policy_evaluator) == 1 &&
      length(aws_lambda_permission.resource_policy_evaluator_config) == 1 &&
      length(data.archive_file.resource_policy_evaluator) == 1 &&
      length(aws_kms_key.security_lambda_logs) == 1
    )
    error_message = "The shipped evaluator must plan exactly one function with its role, policy, log group, invoke permission and log key."
  }

  assert {
    condition = (
      aws_lambda_function.resource_policy_evaluator[0].function_name == "tlz-resource-policy-evaluator" &&
      aws_lambda_function.resource_policy_evaluator[0].handler == "resource_policy_evaluator.lambda_handler" &&
      aws_lambda_function.resource_policy_evaluator[0].runtime == "python3.12"
    )
    error_message = "The shipped function must be tlz-resource-policy-evaluator running resource_policy_evaluator.lambda_handler on python3.12."
  }

  assert {
    condition = toset(flatten([
      for statement in jsondecode(aws_iam_role_policy.resource_policy_evaluator[0].policy).Statement : statement.Action
    ])) == toset(["config:PutEvaluations", "config:GetResourceConfigHistory", "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])
    error_message = "The function role must grant config:PutEvaluations, config:GetResourceConfigHistory (oversized items) and its own logging, nothing else."
  }

  assert {
    condition     = aws_lambda_permission.resource_policy_evaluator_config[0].principal == "config.amazonaws.com" && aws_lambda_permission.resource_policy_evaluator_config[0].action == "lambda:InvokeFunction"
    error_message = "AWS Config must be allowed to invoke the shipped function."
  }

  assert {
    condition     = length(aws_config_organization_custom_rule.resource_policy) == 1 && aws_config_organization_custom_rule.resource_policy["AWS::S3::Bucket"].trigger_types == toset(["ConfigurationItemChangeNotification"])
    error_message = "Exactly the enabled entry must plan a Config rule, with the configuration-change trigger as before."
  }

  assert {
    condition     = length(aws_config_remediation_configuration.resource_policy) == 1 && aws_config_remediation_configuration.resource_policy["AWS::S3::Bucket"].automatic == false
    error_message = "The remediation stays as today: one per entry with remediation_action, never automatic."
  }

  assert {
    condition     = aws_cloudwatch_log_group.resource_policy_evaluator[0].retention_in_days == 365
    error_message = "The function's own log group must carry the one-year default retention."
  }
}

# -----------------------------------------------------------------------------
# Shipped: the Config rule uses the shipped function's ARN. The ARN is only
# known once the function exists, so the override makes it known at plan.
# -----------------------------------------------------------------------------
run "resource_policy_shipped_rule_points_at_the_function" {
  command = plan

  override_resource {
    target          = aws_lambda_function.resource_policy_evaluator
    override_during = plan
    values = {
      arn           = "arn:aws:lambda:eu-central-1:123456789012:function:tlz-resource-policy-evaluator"
      function_name = "tlz-resource-policy-evaluator"
    }
  }

  variables {
    resource_policy_enforcement_evaluator = "shipped"
    resource_policy_enforcement = [
      {
        resource_type   = "AWS::S3::Bucket"
        policy_template = var.s3_template
      }
    ]
  }

  assert {
    condition     = aws_config_organization_custom_rule.resource_policy["AWS::S3::Bucket"].lambda_function_arn == "arn:aws:lambda:eu-central-1:123456789012:function:tlz-resource-policy-evaluator"
    error_message = "With the shipped evaluator the rule must use the shipped function's ARN."
  }

  assert {
    condition     = aws_cloudwatch_log_group.resource_policy_evaluator[0].name == "/aws/lambda/tlz-resource-policy-evaluator" && aws_lambda_permission.resource_policy_evaluator_config[0].function_name == "tlz-resource-policy-evaluator"
    error_message = "The log group and the invoke permission must belong to the shipped function."
  }
}

# -----------------------------------------------------------------------------
# Shipped without an enabled entry plans nothing
# -----------------------------------------------------------------------------
run "resource_policy_shipped_without_entries_plans_nothing" {
  command = plan

  variables {
    resource_policy_enforcement_evaluator = "shipped"
  }

  assert {
    condition     = length(aws_lambda_function.resource_policy_evaluator) == 0 && length(aws_config_organization_custom_rule.resource_policy) == 0
    error_message = "Without an enabled entry the shipped evaluator must plan no function and no rule."
  }
}

# -----------------------------------------------------------------------------
# Rejections at plan time
# -----------------------------------------------------------------------------
run "regression_resource_policy_shipped_with_lambda_arn_rejected" {
  command = plan

  variables {
    resource_policy_enforcement_evaluator  = "shipped"
    resource_policy_enforcement_lambda_arn = "arn:aws:lambda:eu-central-1:123456789012:function:my-own-evaluator"
  }

  expect_failures = [
    var.resource_policy_enforcement_evaluator,
  ]
}

run "regression_resource_policy_evaluator_unknown_value_rejected" {
  command = plan

  variables {
    resource_policy_enforcement_evaluator = "builtin"
  }

  expect_failures = [
    var.resource_policy_enforcement_evaluator,
  ]
}

run "regression_resource_policy_shipped_unsupported_type_rejected" {
  command = plan

  variables {
    resource_policy_enforcement_evaluator = "shipped"
    resource_policy_enforcement = [
      {
        resource_type   = "AWS::SecretsManager::Secret"
        policy_template = var.s3_template
      }
    ]
  }

  expect_failures = [
    var.resource_policy_enforcement_evaluator,
  ]
}

run "regression_resource_policy_shipped_template_without_sid_rejected" {
  command = plan

  variables {
    resource_policy_enforcement_evaluator = "shipped"
    resource_policy_enforcement = [
      {
        resource_type   = "AWS::S3::Bucket"
        policy_template = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Resource\":\"*\",\"Condition\":{\"StringNotEquals\":{\"aws:PrincipalOrgID\":\"o-xxxxxxxxxx\"}}}]}"
      }
    ]
  }

  expect_failures = [
    var.resource_policy_enforcement_evaluator,
  ]
}

run "regression_resource_policy_shipped_template_without_organization_rejected" {
  command = plan

  variables {
    resource_policy_enforcement_evaluator = "shipped"
    resource_policy_enforcement = [
      {
        resource_type   = "AWS::S3::Bucket"
        policy_template = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"DenyInsecure\",\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Resource\":\"*\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}}]}"
      }
    ]
  }

  expect_failures = [
    var.resource_policy_enforcement_evaluator,
  ]
}

run "resource_policy_shipped_organization_id_parameter_satisfies_the_template_check" {
  command = plan

  variables {
    resource_policy_enforcement_evaluator = "shipped"
    resource_policy_enforcement = [
      {
        resource_type    = "AWS::SQS::Queue"
        policy_template  = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"DenyInsecure\",\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"sqs:*\",\"Resource\":\"*\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}}]}"
        input_parameters = { organizationId = "o-xxxxxxxxxx" }
      }
    ]
  }

  assert {
    condition     = jsondecode(aws_config_organization_custom_rule.resource_policy["AWS::SQS::Queue"].input_parameters).organizationId == "o-xxxxxxxxxx"
    error_message = "The organizationId parameter must reach the rule when the template itself names no organization."
  }
}
