data "archive_file" "rotator" {
  type        = "zip"
  source_file = "${path.module}/../rotator/handler.py"
  output_path = "${path.module}/.build/rotator.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "rotator" {
  name               = "llm-gate-rotator"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "rotator_logs" {
  role       = aws_iam_role.rotator.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "rotator" {
  statement {
    sid = "RotateKeySecrets"
    actions = [
      "secretsmanager:DescribeSecret",
      "secretsmanager:GetSecretValue",
      "secretsmanager:PutSecretValue",
      "secretsmanager:UpdateSecretVersionStage",
      "secretsmanager:ListSecretVersionIds",
    ]
    resources = ["${local.secret_arn}/keys/*", "${local.secret_arn}/tokens/*"]
  }
  # Only the rotator creates/deletes key and token secrets and sets their resource policies (provision action).
  statement {
    sid = "ProvisionSecrets"
    actions = [
      "secretsmanager:CreateSecret",
      "secretsmanager:TagResource",
      "secretsmanager:PutResourcePolicy",
      "secretsmanager:DeleteSecret",
      "secretsmanager:RotateSecret",
    ]
    resources = ["${local.secret_arn}/keys/*", "${local.secret_arn}/tokens/*"]
  }
  statement {
    sid       = "StartOwnRotation"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.rotator.arn]
  }
  statement {
    sid     = "ReadAdminAndClients"
    actions = ["secretsmanager:GetSecretValue"]
    resources = concat([for s in aws_secretsmanager_secret.admin : s.arn],
    [aws_secretsmanager_secret.clients.arn, aws_secretsmanager_secret.hcloud.arn, aws_secretsmanager_secret.netbird.arn])
  }
  statement {
    sid       = "WriteDevMachines"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"]
    resources = [aws_secretsmanager_secret.devmachines.arn, aws_secretsmanager_secret.netbird_peers.arn]
  }
  statement {
    sid       = "SyncPrefixList"
    actions   = ["ec2:GetManagedPrefixListEntries", "ec2:ModifyManagedPrefixList"]
    resources = [aws_ec2_managed_prefix_list.devmachines.arn]
  }
  statement {
    sid       = "DescribePrefixLists"
    actions   = ["ec2:DescribeManagedPrefixLists"]
    resources = ["*"]
  }
  statement {
    sid = "WriteDirectory"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:PutSecretValue",
      "secretsmanager:GetResourcePolicy",
      "secretsmanager:PutResourcePolicy",
    ]
    resources = [aws_secretsmanager_secret.directory.arn]
  }
  statement {
    sid       = "WriteBlocks"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"]
    resources = [aws_secretsmanager_secret.blocks.arn]
  }
  statement {
    sid       = "PublishMetrics"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["llm-gate"]
    }
  }
}

resource "aws_iam_role_policy" "rotator" {
  name   = "llm-gate-rotator"
  role   = aws_iam_role.rotator.id
  policy = data.aws_iam_policy_document.rotator.json
}

resource "aws_cloudwatch_log_group" "rotator" {
  name              = "/aws/lambda/llm-gate-rotator"
  retention_in_days = 90
}

resource "aws_lambda_function" "rotator" {
  function_name    = "llm-gate-rotator"
  role             = aws_iam_role.rotator.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.rotator.output_path
  source_code_hash = data.archive_file.rotator.output_base64sha256
  timeout          = 120
  memory_size      = 256
  environment {
    variables = {
      PREFIX            = "llm-gate"
      PREFIX_LIST_ID    = aws_ec2_managed_prefix_list.devmachines.id
      TOKEN_GRACE_HOURS = tostring(var.token_grace_hours)
      HOST_ROLE_ARN     = aws_iam_role.gate.arn
      ROTATOR_ROLE_ARN  = aws_iam_role.rotator.arn
    }
  }
  depends_on = [aws_cloudwatch_log_group.rotator]
}

resource "aws_lambda_permission" "secretsmanager" {
  statement_id   = "AllowSecretsManagerRotation"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.rotator.function_name
  principal      = "secretsmanager.amazonaws.com"
  source_account = local.account
}

locals {
  schedules = {
    usage     = { expr = "rate(10 minutes)", input = { action = "usage_check" } }
    sync      = { expr = "rate(5 minutes)", input = { action = "sync_devmachines" } }
    reconcile = { expr = "rate(1 day)", input = { action = "reconcile" } }
    directory = { expr = "rate(1 hour)", input = { action = "sync_directory" } }
    creds     = { expr = "rate(1 hour)", input = { action = "check_credentials" } }
  }
}

resource "aws_cloudwatch_event_rule" "rotator" {
  for_each            = local.schedules
  name                = "llm-gate-${each.key}"
  schedule_expression = each.value.expr
}

resource "aws_cloudwatch_event_target" "rotator" {
  for_each = local.schedules
  rule     = aws_cloudwatch_event_rule.rotator[each.key].name
  arn      = aws_lambda_function.rotator.arn
  input    = jsonencode(each.value.input)
}

resource "aws_lambda_permission" "events" {
  for_each      = local.schedules
  statement_id  = "AllowEvents-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.rotator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.rotator[each.key].arn
}

resource "aws_cloudwatch_log_metric_filter" "allowlist_off" {
  name           = "llm-gate-allowlist-not-enforced"
  log_group_name = aws_cloudwatch_log_group.rotator.name
  pattern        = "\"ALLOWLIST NOT ENFORCED\""
  metric_transformation {
    name      = "AllowlistNotEnforced"
    namespace = "llm-gate"
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "openrouter_foreign_key" {
  name           = "llm-gate-openrouter-foreign-key"
  log_group_name = aws_cloudwatch_log_group.rotator.name
  pattern        = "\"OPENROUTER FOREIGN KEY\""
  metric_transformation {
    name      = "OpenRouterForeignKey"
    namespace = "llm-gate"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "openrouter_foreign_key" {
  alarm_name          = "llm-gate-openrouter-foreign-key"
  alarm_description   = "The rotator met an OpenRouter key outside the gate workspace and left it untouched. Check llm-gate/keys/openrouter/* and the rotator log."
  namespace           = "llm-gate"
  metric_name         = "OpenRouterForeignKey"
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "rotator_errors" {
  alarm_name          = "llm-gate-rotator-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.rotator.function_name }
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "allowlist_off" {
  alarm_name          = "llm-gate-allowlist-not-enforced"
  namespace           = "llm-gate"
  metric_name         = "AllowlistNotEnforced"
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

# check_credentials publishes AdminKeyDaysLeft hourly; a key the provider rejects is published as 0 days.
resource "aws_cloudwatch_metric_alarm" "openrouter_mgmt_key_expiry" {
  for_each            = { "7d" = 7, "3d" = 3, "1d" = 1 }
  alarm_name          = "llm-gate-openrouter-management-key-expires-${each.key}"
  alarm_description   = "OpenRouter management key (llm-gate/admin/openrouter) expires in ${each.value} day(s) or less. Create a new management key in OpenRouter and store it with ./gatectl init-provider openrouter."
  namespace           = "llm-gate"
  metric_name         = "AdminKeyDaysLeft"
  dimensions          = { Provider = "openrouter" }
  statistic           = "Minimum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = each.value
  comparison_operator = "LessThanOrEqualToThreshold"
  treat_missing_data  = "ignore"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}
