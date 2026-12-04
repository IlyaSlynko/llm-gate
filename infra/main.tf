terraform {
  required_version = ">= 1.6"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
}

provider "aws" {
  profile = var.aws_profile
  region  = var.region
  default_tags {
    tags = { app = "llm-gate", managed_by = "terraform" }
  }
}

variable "aws_profile" {
  type    = string
  default = "default"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "instance_type" {
  type    = string
  default = "t4g.small"
}

variable "netbird_version" {
  type    = string
  default = "0.84.1"
}

variable "dns_zone" {
  type        = string
  description = "Public Route53 hosted zone that holds the gate records, e.g. example.com."
}

variable "gate_domain" {
  type        = string
  description = "Public name of the gate inside dns_zone, e.g. llm-gate.example.com."
}

variable "token_grace_hours" {
  type    = number
  default = 24
}

data "aws_caller_identity" "me" {}

data "aws_vpc" "default" {
  default = true
}

data "aws_subnet" "gate" {
  vpc_id            = data.aws_vpc.default.id
  availability_zone = "${var.region}a"
  default_for_az    = true
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-arm64-server-*"]
  }
}

locals {
  account    = data.aws_caller_identity.me.account_id
  secret_arn = "arn:aws:secretsmanager:${var.region}:${local.account}:secret:llm-gate"
}

resource "aws_secretsmanager_secret" "admin" {
  for_each    = toset(["openai", "openrouter"])
  name        = "llm-gate/admin/${each.key}"
  description = "${each.key} admin/management key. Read only by the rotator Lambda and operators."
}

resource "aws_secretsmanager_secret" "clients" {
  name        = "llm-gate/clients"
  description = "Per developer: IAM user, NetBird peers, hcloud dev machines, limits, providers."
}

resource "aws_secretsmanager_secret" "hcloud" {
  name        = "llm-gate/hcloud"
  description = "Hetzner Cloud API token of the dev machines project. Read only by the rotator."
}

resource "aws_secretsmanager_secret" "netbird" {
  name        = "llm-gate/netbird"
  description = "Read-only (auditor) NetBird API token {api, token}. Read only by the rotator."
}

resource "aws_secretsmanager_secret" "netbird_peers" {
  name        = "llm-gate/netbird-peers"
  description = "NetBird group -> peer IPv4s of the groups bound to developers, written by the rotator every 5 minutes."
}

resource "aws_secretsmanager_secret" "devmachines" {
  name        = "llm-gate/devmachines"
  description = "hcloud server name -> IPv4, written by the rotator every 5 minutes."
}

resource "aws_secretsmanager_secret" "directory" {
  name        = "llm-gate/directory"
  description = "Developer email -> llm-gate name and IAM user for llm-gate-agent; value and resource policy are owned by the rotator."
}

resource "aws_secretsmanager_secret" "blocks" {
  name        = "llm-gate/blocks"
  description = "Active spend/manual blocks, written by the rotator and gatectl."
}

resource "aws_secretsmanager_secret" "netbird_setup_key" {
  name                    = "llm-gate/netbird-setup-key"
  description             = "One-time NetBird setup key for enrolling the gate host."
  recovery_window_in_days = 0
}

# Upstream keys and gate tokens get the same lock from gatectl when it creates them.
locals {
  locked_secrets = {
    admin-openai     = { arn = aws_secretsmanager_secret.admin["openai"].arn, readers = [aws_iam_role.rotator.arn] }
    admin-openrouter = { arn = aws_secretsmanager_secret.admin["openrouter"].arn, readers = [aws_iam_role.rotator.arn] }
    hcloud           = { arn = aws_secretsmanager_secret.hcloud.arn, readers = [aws_iam_role.rotator.arn] }
    netbird-api      = { arn = aws_secretsmanager_secret.netbird.arn, readers = [aws_iam_role.rotator.arn] }
    netbird          = { arn = aws_secretsmanager_secret.netbird_setup_key.arn, readers = [aws_iam_role.gate.arn] }
  }
}

data "aws_iam_policy_document" "locked" {
  for_each = local.locked_secrets
  statement {
    sid       = "OnlyNamedReaders"
    effect    = "Deny"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values   = each.value.readers
    }
  }
}

resource "aws_secretsmanager_secret_policy" "locked" {
  for_each            = local.locked_secrets
  secret_arn          = each.value.arn
  policy              = data.aws_iam_policy_document.locked[each.key].json
  block_public_policy = true
}

data "aws_route53_zone" "gate" {
  name         = var.dns_zone
  private_zone = false
}

resource "aws_route53_record" "gate" {
  zone_id = data.aws_route53_zone.gate.zone_id
  name    = var.gate_domain
  type    = "A"
  ttl     = 300
  records = [aws_eip.gate.public_ip]
}

# Owner of every OpenAI file/batch created through the gate: the project is shared, so the gate enforces isolation.
resource "aws_dynamodb_table" "objects" {
  name         = "llm-gate-objects"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  ttl {
    attribute_name = "expires"
    enabled        = true
  }
  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_s3_bucket" "artifacts" {
  bucket        = "llm-gate-artifacts-${local.account}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration {
      days = 30
    }
  }
}

output "eip" {
  value = aws_eip.gate.public_ip
}

output "instance_id" {
  value = aws_instance.gate.id
}

output "artifacts_bucket" {
  value = aws_s3_bucket.artifacts.bucket
}

output "rotator_arn" {
  value = aws_lambda_function.rotator.arn
}

output "gate_url" {
  value = "https://${var.gate_domain}"
}

output "devmachines_prefix_list" {
  value = aws_ec2_managed_prefix_list.devmachines.id
}
