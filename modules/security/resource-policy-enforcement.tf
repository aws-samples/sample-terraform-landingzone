# =============================================================================
# Resource Policy Enforcement (G5)
# =============================================================================

locals {
  # aws_config_organization_custom_rule requires the ARN of a Lambda evaluator.
  # Without one the rule cannot be created at all, so the rule set stays empty
  # until an evaluator ARN is supplied instead of planning a resource AWS rejects.
  # The shipped evaluator is the module's own function below, so with it the
  # evaluator is always available.
  resource_policy_evaluator_shipped   = var.resource_policy_enforcement_evaluator == "shipped"
  resource_policy_evaluator_available = local.resource_policy_evaluator_shipped || var.resource_policy_enforcement_lambda_arn != ""

  configured_resource_policies = {
    for rpe in var.resource_policy_enforcement : rpe.resource_type => rpe
    if rpe.enabled
  }

  enabled_resource_policies = (
    local.resource_policy_evaluator_available
    ? local.configured_resource_policies
    : {}
  )

  # The shipped function exists only while a rule would use it. one() is null
  # while the function is absent, and then no rule references it either.
  resource_policy_shipped_function_count = local.resource_policy_evaluator_shipped && length(local.configured_resource_policies) > 0 ? 1 : 0
  resource_policy_evaluator_arn = (
    local.resource_policy_evaluator_shipped
    ? one(aws_lambda_function.resource_policy_evaluator[*].arn)
    : var.resource_policy_enforcement_lambda_arn
  )

  resource_policy_has_deployment_targets = anytrue([
    for rpe in var.resource_policy_enforcement : length(rpe.deployment_targets) > 0
  ])

  # Network perimeter: the effective VPC ID set for the template placeholder.
  # managed_vpc_only keeps the perimeter to the VPCs this landing zone manages;
  # otherwise the declared pre-existing VPCs widen it.
  resource_policy_perimeter_vpc_ids = (
    var.resource_policy_enforcement_network_perimeter.enabled
    ? distinct(
      var.resource_policy_enforcement_network_perimeter.managed_vpc_only
      ? var.resource_policy_enforcement_network_perimeter.managed_vpc_ids
      : concat(
        var.resource_policy_enforcement_network_perimeter.managed_vpc_ids,
        var.resource_policy_enforcement_network_perimeter.additional_vpc_ids,
      )
    )
    : []
  )

  # The placeholder is replaced in its quoted form with the JSON array of the
  # perimeter VPC IDs, so the template is valid JSON before the replacement (a
  # string value) and after it (an array value).
  resource_policy_templates = {
    for key, rpe in local.enabled_resource_policies : key => (
      var.resource_policy_enforcement_network_perimeter.enabled
      ? replace(
        rpe.policy_template,
        "\"{{NETWORK_PERIMETER_VPC_IDS}}\"",
        jsonencode(local.resource_policy_perimeter_vpc_ids),
      )
      : rpe.policy_template
    )
  }
}

resource "aws_config_organization_custom_rule" "resource_policy" {
  for_each = local.enabled_resource_policies

  name = "tlz-${each.value.policy_set}-rp-${lower(replace(each.value.resource_type, "::", "-"))}"
  # The entry's own parameters ride along with the template; policyTemplate is
  # merged last so a colliding user key can never displace it (the variable
  # validation rejects that key as well).
  input_parameters = jsonencode(merge(
    each.value.input_parameters,
    { policyTemplate = local.resource_policy_templates[each.key] },
  ))
  lambda_function_arn  = local.resource_policy_evaluator_arn
  trigger_types        = ["ConfigurationItemChangeNotification"]
  resource_types_scope = [each.value.resource_type]

  # AWS Config invokes the shipped function from every member account; the
  # permission has to exist before the rule is created.
  depends_on = [aws_securityhub_account.this, aws_lambda_permission.resource_policy_evaluator_config]
}

# =============================================================================
# Shipped evaluator (resource_policy_enforcement_evaluator = "shipped")
# =============================================================================
# The module's own detection-only evaluator: lambda/resource_policy_evaluator.py
# reads the resource policy from the configuration item, compares it with the
# policyTemplate parameter of the rule and reports the evaluation. It makes no
# call besides config:PutEvaluations and, for an item AWS Config delivers as an
# oversized notification, config:GetResourceConfigHistory to read that item; its
# role grants these two and its own logging only, and a finding never changes a
# policy. Remediation stays with
# aws_config_remediation_configuration.resource_policy below (manual, per entry).

data "archive_file" "resource_policy_evaluator" {
  count = local.resource_policy_shipped_function_count

  type        = "zip"
  source_file = "${path.module}/lambda/resource_policy_evaluator.py"
  output_path = "${path.module}/lambda/resource_policy_evaluator.zip"
}

resource "aws_iam_role" "resource_policy_evaluator" {
  count = local.resource_policy_shipped_function_count

  name = "tlz-resource-policy-evaluator"

  assume_role_policy = jsonencode(jsondecode(templatefile("${path.module}/../../configurations/policies/security/lambda-trust-policy.json", {
    dns_suffix = local.dns_suffix
  })))
}

resource "aws_iam_role_policy" "resource_policy_evaluator" {
  count = local.resource_policy_shipped_function_count

  name = "resource-policy-evaluator"
  role = aws_iam_role.resource_policy_evaluator[0].id

  # config:PutEvaluations and config:GetResourceConfigHistory take no
  # resource-level permission, so their Resource is "*" by necessity; the log
  # statement is limited to the function's own log group.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "PutEvaluations"
        Effect   = "Allow"
        Action   = "config:PutEvaluations"
        Resource = "*"
      },
      {
        Sid      = "ReadOversizedItems"
        Effect   = "Allow"
        Action   = "config:GetResourceConfigHistory"
        Resource = "*"
      },
      {
        Sid    = "FunctionLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "${local.arn_prefix}:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/tlz-resource-policy-evaluator:*"
      },
    ]
  })
}

resource "aws_lambda_function" "resource_policy_evaluator" {
  count = local.resource_policy_shipped_function_count

  function_name    = "tlz-resource-policy-evaluator"
  description      = "Evaluates resource policies against the baseline template of the resource policy enforcement Config rules (detection only)"
  runtime          = "python3.12"
  handler          = "resource_policy_evaluator.lambda_handler"
  role             = aws_iam_role.resource_policy_evaluator[0].arn
  filename         = data.archive_file.resource_policy_evaluator[0].output_path
  source_code_hash = data.archive_file.resource_policy_evaluator[0].output_base64sha256
  timeout          = 30

  # AWS Config invokes the function asynchronously from every member account,
  # and a configuration change can touch many resources at once: a bounded
  # reservation as for the module's other control-plane functions.
  reserved_concurrent_executions = 10

  depends_on = [aws_iam_role_policy.resource_policy_evaluator]
}

# The function's own execution log group — same class and reasoning as
# aws_cloudwatch_log_group.macie_session_settings (README, "Lambda execution
# log groups"). CreateLogGroup is create-only: an account where the function
# has already run must import the group.
resource "aws_cloudwatch_log_group" "resource_policy_evaluator" {
  count = local.resource_policy_shipped_function_count

  name              = "/aws/lambda/${aws_lambda_function.resource_policy_evaluator[0].function_name}"
  retention_in_days = var.resource_policy_evaluator_log_retention_days
  kms_key_id        = aws_kms_key.security_lambda_logs[0].arn
}

# An organization Config rule's evaluator is invoked by AWS Config from every
# member account, so the statement names the service principal without a
# source account (the same shape as the config-rules module uses).
resource "aws_lambda_permission" "resource_policy_evaluator_config" {
  count = local.resource_policy_shipped_function_count

  statement_id  = "AllowConfigInvocation"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.resource_policy_evaluator[0].function_name
  principal     = "config.${local.dns_suffix}"

  depends_on = [aws_cloudwatch_log_group.resource_policy_evaluator]
}

check "resource_policy_enforcement_requires_evaluator" {
  assert {
    condition     = length(local.configured_resource_policies) == 0 || local.resource_policy_evaluator_available
    error_message = "resource_policy_enforcement contains enabled entries but resource_policy_enforcement_lambda_arn is empty. aws_config_organization_custom_rule requires the ARN of a Lambda evaluator, so no Config rule and no remediation is created. Deploy the evaluator and pass its ARN to activate the rules."
  }
}

resource "aws_config_remediation_configuration" "resource_policy" {
  for_each = {
    for key, rpe in local.enabled_resource_policies : key => rpe
    if rpe.remediation_action != null
  }

  config_rule_name = aws_config_organization_custom_rule.resource_policy[each.key].name
  target_id        = each.value.remediation_action
  target_type      = "SSM_DOCUMENT"
  automatic        = false
}

check "resource_policy_deployment_targets_warning" {
  assert {
    condition     = !local.resource_policy_has_deployment_targets
    error_message = "One or more resource_policy_enforcement entries have deployment_targets set. Terraform cannot dynamically create providers for cross-account Config rule deployment. Per-account deployment requires Terragrunt per-account stacks or relies on the Config organization rule propagation mechanism."
  }
}
