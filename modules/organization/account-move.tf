# =============================================================================
# Account Move Automation (EventBridge + Lambda)
# Logs the CreateAccount and MoveAccount events of Organizations. With
# var.account_move_action at its default (log) the function moves no account;
# report publishes what enforce would do to the SCP change alert topic, and
# enforce quarantines an account created outside var.declared_account_ous and
# moves an account back to its declared OU after a move by a caller that is
# not exempt.
# =============================================================================

# Organizations delivers CreateAccount and MoveAccount to EventBridge in the
# same single region as the SCP change events, so every regional resource of
# this function (rule, target, permission, function, log group and its key)
# names local.scp_revert_region (scp-revert.tf): us-east-1 in the aws
# partition, the stack's region in the others.

locals {
  # Account creation is asynchronous: the CreateAccount call carries no
  # account ID, the CreateAccountResult service event does (Organizations user
  # guide, "Logging AWS Organizations API calls with CloudTrail"). report and
  # enforce add that event to the rule; log keeps the pattern as it is.
  account_move_event_names = concat(
    ["CreateAccount", "MoveAccount"],
    var.account_move_action == "log" ? [] : ["CreateAccountResult"],
  )
  account_move_detail_types = concat(
    ["AWS API Call via CloudTrail"],
    var.account_move_action == "log" ? [] : ["AWS Service Event via CloudTrail"],
  )

  # What the function reads with report and enforce: the declared accounts by
  # e-mail with their OU IDs, the quarantine OU and SCP, the exempt principals
  # and, for report, the alert topic. Resolved here from the module's own OU
  # IDs; an OU the map names and this module has not placed resolves to "",
  # which the function logs as NOT MOVED.
  # shortcut: the declared map travels in one environment variable, and Lambda
  # caps all of a function's variables at 4 KB together; package it beside the
  # code once a configuration declares more than about fifty accounts.
  account_move_environment = var.account_move_action == "log" ? {} : merge(
    {
      ACCOUNT_MOVE_ACTION            = var.account_move_action
      ACCOUNT_MOVE_DECLARED_OUS      = jsonencode({ for email, ou in var.declared_account_ous : email => lookup(local.ou_name_to_id, ou, "") })
      ACCOUNT_MOVE_QUARANTINE_OU_ID  = lookup(local.ou_name_to_id, var.quarantine_ou_name, "")
      ACCOUNT_MOVE_QUARANTINE_SCP_ID = try(aws_organizations_policy.quarantine[0].id, "")
      ACCOUNT_MOVE_EXEMPT_ARNS       = jsonencode(var.scp_revert_exempt_principal_arns)
    },
    var.account_move_action == "report" ? {
      ACCOUNT_MOVE_ALERT_TOPIC_ARN = try(aws_sns_topic.scp_revert[0].arn, "")
    } : {},
  )
}

data "archive_file" "account_move" {
  count       = var.enable_account_move_automation ? 1 : 0
  type        = "zip"
  output_path = "${path.module}/lambda/account_move.zip"

  source {
    content  = file("${path.module}/lambda/account_move.py")
    filename = "index.py"
  }
}

resource "aws_cloudwatch_log_group" "account_move" {
  count             = var.enable_account_move_automation ? 1 : 0
  region            = local.scp_revert_region
  name              = "/aws/lambda/tlz-account-move"
  retention_in_days = var.account_move_log_retention_days
  kms_key_id        = aws_kms_key.cloudwatch_logs[local.scp_revert_kms_key].arn
}

resource "aws_iam_role" "account_move_lambda" {
  count = var.enable_account_move_automation ? 1 : 0
  name  = "tlz-account-move-lambda"

  assume_role_policy = jsonencode(jsondecode(templatefile("${path.module}/../../configurations/policies/organization/lambda-trust-policy.json", {
    dns_suffix = local.dns_suffix
  })))
}

resource "aws_iam_role_policy" "account_move_orgs" {
  count = var.enable_account_move_automation ? 1 : 0
  name  = "account-move-organizations"
  role  = aws_iam_role.account_move_lambda[0].id

  # log renders the two read actions of the previous releases unchanged;
  # enforce adds organizations:MoveAccount and AttachPolicy, report the
  # publish grant on the alert topic and its key.
  policy = jsonencode(jsondecode(templatefile("${path.module}/../../configurations/policies/organization/account-move-orgs-policy.json", {
    account_move_action = var.account_move_action
    alert_topic_arn     = try(aws_sns_topic.scp_revert[0].arn, "")
    alert_topic_key_arn = try(aws_kms_key.sns_topics[local.scp_revert_kms_key].arn, "")
  })))
}

resource "aws_iam_role_policy" "account_move_logs" {
  count = var.enable_account_move_automation ? 1 : 0
  name  = "account-move-cloudwatch-logs"
  role  = aws_iam_role.account_move_lambda[0].id

  policy = jsonencode(jsondecode(templatefile("${path.module}/../../configurations/policies/organization/account-move-logs-policy.json", {
    arn_prefix        = local.arn_prefix
    master_account_id = local.master_account_id
  })))
}

resource "aws_lambda_function" "account_move" {
  count         = var.enable_account_move_automation ? 1 : 0
  region        = local.scp_revert_region
  function_name = "tlz-account-move"
  role          = aws_iam_role.account_move_lambda[0].arn
  handler       = "index.handler"
  runtime       = "python3.12"
  timeout       = 60

  # Cap on parallel executions — same reasoning as on the auto-detach Lambda:
  # the function reacts to rare Organizations control-plane events
  # (CreateAccount, MoveAccount), so a small reserved pool is ample and bounds
  # a runaway invocation storm instead of letting it drain the account's
  # concurrency pool. Not 1 as on policy_strategy_detach: that function is
  # called synchronously by Terraform one call at a time, while this one is
  # invoked asynchronously by EventBridge and a burst of account moves can
  # legitimately overlap.
  reserved_concurrent_executions = 10

  filename         = data.archive_file.account_move[0].output_path
  source_code_hash = data.archive_file.account_move[0].output_base64sha256

  # Only report and enforce hand the function variables; log keeps the
  # function without an environment block, as the previous releases did.
  dynamic "environment" {
    for_each = length(local.account_move_environment) == 0 ? [] : [local.account_move_environment]

    content {
      variables = environment.value
    }
  }

  lifecycle {
    precondition {
      condition     = var.account_move_action == "log" || var.quarantine_ou_name != ""
      error_message = "account_move_action = report or enforce requires quarantine_ou_name: the quarantine OU is where an account created outside the declaration is moved to."
    }

    # Not a check block: a check only warns, and with an empty map every
    # account that is created would be quarantined.
    precondition {
      condition     = var.account_move_action != "enforce" || length(var.declared_account_ous) > 0
      error_message = "account_move_action = enforce requires a non-empty declared_account_ous — with an empty map the function would quarantine every account that is created, the declared ones included."
    }

    precondition {
      condition     = var.account_move_action != "report" || var.enable_scp_revert_detection
      error_message = "account_move_action = report requires enable_scp_revert_detection = true: the findings are published to the SCP change alert topic."
    }
  }

  depends_on = [aws_cloudwatch_log_group.account_move]
}

resource "aws_cloudwatch_event_rule" "account_move" {
  count  = var.enable_account_move_automation ? 1 : 0
  region = local.scp_revert_region
  # EventBridge PutRule is an upsert — see var.account_move_rule_name for why
  # an apply-test must scope this.
  name        = var.account_move_rule_name
  description = "Triggers account move Lambda on Organizations CreateAccount and MoveAccount events"

  event_pattern = jsonencode({
    source      = ["aws.organizations"]
    detail-type = local.account_move_detail_types
    detail = {
      eventSource = ["organizations.${local.dns_suffix}"]
      eventName   = local.account_move_event_names
    }
  })
}

resource "aws_cloudwatch_event_target" "account_move" {
  count     = var.enable_account_move_automation ? 1 : 0
  region    = local.scp_revert_region
  rule      = aws_cloudwatch_event_rule.account_move[0].name
  target_id = "account-move-lambda"
  arn       = aws_lambda_function.account_move[0].arn
}

resource "aws_lambda_permission" "account_move_eventbridge" {
  count         = var.enable_account_move_automation ? 1 : 0
  region        = local.scp_revert_region
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.account_move[0].function_name
  principal     = "events.${local.dns_suffix}"
  source_arn    = aws_cloudwatch_event_rule.account_move[0].arn
}
