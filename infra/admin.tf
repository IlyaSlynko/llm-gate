variable "admin_domain" {
  type        = string
  description = "Public name of the admin dashboard inside dns_zone, e.g. admin.llm-gate.example.com."
}

variable "admin_oidc_issuer" {
  type        = string
  description = "OIDC issuer URL for dashboard login, e.g. https://sso.example.com/realms/main."
}

variable "admin_group" {
  type    = string
  default = "llm-gate-admins"
}

resource "aws_secretsmanager_secret" "admin_oidc" {
  name        = "llm-gate/admin-oidc"
  description = "OIDC client credentials and session key of the admin dashboard. Written by scripts/keycloak-admin-client.sh or by hand."
}

resource "aws_cloudwatch_log_group" "requests" {
  name              = "/llm-gate/requests"
  retention_in_days = 30
}

# Audit trail of dashboard logins and actions.
resource "aws_cloudwatch_log_group" "admin" {
  name              = "/aws/lambda/llm-gate-admin"
  retention_in_days = 365
}

resource "aws_iam_role" "admin" {
  name               = "llm-gate-admin"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "admin_logs" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "admin" {
  statement {
    sid       = "OwnOidcSecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.admin_oidc.arn]
  }
  statement {
    sid       = "EditClientsAndBlocks"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue", "secretsmanager:DescribeSecret"]
    resources = [aws_secretsmanager_secret.clients.arn, aws_secretsmanager_secret.blocks.arn]
  }
  statement {
    sid       = "ReadDevMachines"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.devmachines.arn, aws_secretsmanager_secret.netbird_peers.arn]
  }
  # Metadata only (ages, rotation state, whether a credential is set); the values stay unreadable.
  statement {
    sid     = "DescribeCredentialSecrets"
    actions = ["secretsmanager:DescribeSecret", "secretsmanager:ListSecretVersionIds"]
    resources = concat(["${local.secret_arn}/keys/*", "${local.secret_arn}/tokens/*", aws_secretsmanager_secret.hcloud.arn,
      aws_secretsmanager_secret.netbird.arn],
    [for s in aws_secretsmanager_secret.admin : s.arn])
  }
  statement {
    sid       = "RotateKeys"
    actions   = ["secretsmanager:RotateSecret"]
    resources = ["${local.secret_arn}/keys/*"]
  }
  statement {
    sid       = "CallRotator"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.rotator.arn]
  }
  statement {
    sid       = "QueryLogs"
    actions   = ["logs:StartQuery"]
    resources = ["${aws_cloudwatch_log_group.requests.arn}:*", "${aws_cloudwatch_log_group.admin.arn}:*"]
  }
  statement {
    sid       = "QueryResults"
    actions   = ["logs:GetQueryResults", "logs:StopQuery"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "admin" {
  name   = "llm-gate-admin"
  role   = aws_iam_role.admin.id
  policy = data.aws_iam_policy_document.admin.json
}

resource "aws_secretsmanager_secret_policy" "admin_oidc" {
  secret_arn          = aws_secretsmanager_secret.admin_oidc.arn
  block_public_policy = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyDashboard"
      Effect    = "Deny"
      Principal = "*"
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
      Condition = { ArnNotEquals = { "aws:PrincipalArn" = [aws_iam_role.admin.arn] } }
    }]
  })
}

data "archive_file" "admin" {
  type        = "zip"
  output_path = "${path.module}/.build/admin.zip"
  source {
    content  = file("${path.module}/../admin/app.py")
    filename = "app.py"
  }
  source {
    content  = file("${path.module}/../ops/llmgate.py")
    filename = "llmgate.py"
  }
  source {
    content  = file("${path.module}/../admin/static/index.html")
    filename = "static/index.html"
  }
  source {
    content  = file("${path.module}/../admin/static/app.js")
    filename = "static/app.js"
  }
  source {
    content  = file("${path.module}/../admin/static/app.css")
    filename = "static/app.css"
  }
}

resource "aws_lambda_function" "admin" {
  function_name    = "llm-gate-admin"
  role             = aws_iam_role.admin.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "app.handler"
  filename         = data.archive_file.admin.output_path
  source_code_hash = data.archive_file.admin.output_base64sha256
  timeout          = 29
  memory_size      = 256
  environment {
    variables = {
      OIDC_ISSUER        = var.admin_oidc_issuer
      OIDC_SECRET_ID     = aws_secretsmanager_secret.admin_oidc.name
      ADMIN_GROUP        = var.admin_group
      BASE_URL           = "https://${var.admin_domain}"
      REQUESTS_LOG_GROUP = aws_cloudwatch_log_group.requests.name
    }
  }
  depends_on = [aws_cloudwatch_log_group.admin]
}

resource "aws_apigatewayv2_api" "admin" {
  name                         = "llm-gate-admin"
  protocol_type                = "HTTP"
  disable_execute_api_endpoint = true
}

resource "aws_apigatewayv2_integration" "admin" {
  api_id                 = aws_apigatewayv2_api.admin.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.admin.invoke_arn
  payload_format_version = "2.0"
  timeout_milliseconds   = 29000
}

resource "aws_apigatewayv2_route" "admin" {
  api_id    = aws_apigatewayv2_api.admin.id
  route_key = "$default"
  target    = "integrations/${aws_apigatewayv2_integration.admin.id}"
}

resource "aws_apigatewayv2_stage" "admin" {
  api_id      = aws_apigatewayv2_api.admin.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = 40
    throttling_rate_limit  = 20
  }
}

resource "aws_lambda_permission" "admin_api" {
  statement_id  = "AllowApiGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.admin.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.admin.execution_arn}/*/*"
}

resource "aws_acm_certificate" "admin" {
  domain_name       = var.admin_domain
  validation_method = "DNS"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "admin_validation" {
  for_each = { for o in aws_acm_certificate.admin.domain_validation_options : o.domain_name => o }
  zone_id  = data.aws_route53_zone.gate.zone_id
  name     = each.value.resource_record_name
  type     = each.value.resource_record_type
  records  = [each.value.resource_record_value]
  ttl      = 300
}

resource "aws_acm_certificate_validation" "admin" {
  certificate_arn         = aws_acm_certificate.admin.arn
  validation_record_fqdns = [for r in aws_route53_record.admin_validation : r.fqdn]
}

resource "aws_apigatewayv2_domain_name" "admin" {
  domain_name = var.admin_domain
  domain_name_configuration {
    certificate_arn = aws_acm_certificate_validation.admin.certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

resource "aws_apigatewayv2_api_mapping" "admin" {
  api_id      = aws_apigatewayv2_api.admin.id
  domain_name = aws_apigatewayv2_domain_name.admin.id
  stage       = aws_apigatewayv2_stage.admin.id
}

resource "aws_route53_record" "admin" {
  zone_id = data.aws_route53_zone.gate.zone_id
  name    = var.admin_domain
  type    = "A"
  alias {
    name                   = aws_apigatewayv2_domain_name.admin.domain_name_configuration[0].target_domain_name
    zone_id                = aws_apigatewayv2_domain_name.admin.domain_name_configuration[0].hosted_zone_id
    evaluate_target_health = false
  }
}

output "admin_url" {
  value = "https://${var.admin_domain}"
}
