# Every alarm notifies this topic on ALARM and on OK. Subscribers are added outside Terraform
# (scripts/subscribe-alarms.sh), so an on-call webhook URL with its token never lands in Terraform state.
resource "aws_sns_topic" "alarms" {
  name = "llm-gate-alarms"
}

resource "aws_sns_topic_policy" "alarms" {
  arn = aws_sns_topic.alarms.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "CloudWatchAlarms"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alarms.arn
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }]
  })
}

locals {
  alarm_actions = [aws_sns_topic.alarms.arn]
}

resource "aws_cloudwatch_log_metric_filter" "gate_health" {
  name           = "llm-gate-gate-health"
  log_group_name = aws_cloudwatch_log_group.requests.name
  pattern        = "{ $.msg = \"health\" }"
  metric_transformation {
    name      = "GateHeartbeat"
    namespace = "llm-gate"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "gate_heartbeat" {
  alarm_name          = "llm-gate-gate-heartbeat"
  alarm_description   = "The gate stopped sending its 1-minute health line to /llm-gate/requests: host, service or log shipping is down."
  namespace           = "llm-gate"
  metric_name         = "GateHeartbeat"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 2
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_log_metric_filter" "gate_errors" {
  name           = "llm-gate-gate-errors"
  log_group_name = aws_cloudwatch_log_group.requests.name
  pattern        = "{ $.level = \"ERROR\" }"
  metric_transformation {
    name      = "GateErrors"
    namespace = "llm-gate"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "gate_errors" {
  alarm_name          = "llm-gate-gate-errors"
  alarm_description   = "ERROR lines from the gate (token unreadable, stale dev machine sync, upstream errors...). See /llm-gate/requests or the dashboard."
  namespace           = "llm-gate"
  metric_name         = "GateErrors"
  statistic           = "Sum"
  period              = 900
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "admin_errors" {
  alarm_name          = "llm-gate-admin-errors"
  alarm_description   = "Unhandled errors in the admin dashboard Lambda."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.admin.function_name }
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

output "alarms_topic" {
  value = aws_sns_topic.alarms.arn
}
