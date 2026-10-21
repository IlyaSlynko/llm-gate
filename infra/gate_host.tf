# Entries are owned by the rotator's sync_devmachines (hcloud IPv4 of bound dev machines).
resource "aws_ec2_managed_prefix_list" "devmachines" {
  name           = "llm-gate-devmachines"
  address_family = "IPv4"
  max_entries    = 40
  lifecycle {
    ignore_changes = [entry]
  }
}

resource "aws_security_group" "gate" {
  name        = "llm-gate"
  description = "llm-gate exit: only NetBird WireGuard inbound"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description     = "HTTPS from bound dev machines"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [aws_ec2_managed_prefix_list.devmachines.id]
  }

  ingress {
    description = "NetBird WireGuard"
    from_port   = 51820
    to_port     = 51820
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
}

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "gate" {
  name               = "llm-gate-host"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "gate_ssm" {
  role       = aws_iam_role.gate.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "gate" {
  statement {
    sid     = "ReadGateSecrets"
    actions = ["secretsmanager:GetSecretValue"]
    resources = [
      "${local.secret_arn}/keys/*",
      "${local.secret_arn}/tokens/*",
      aws_secretsmanager_secret.clients.arn,
      aws_secretsmanager_secret.blocks.arn,
      aws_secretsmanager_secret.devmachines.arn,
      aws_secretsmanager_secret.netbird_peers.arn,
      aws_secretsmanager_secret.netbird_setup_key.arn,
    ]
  }
  statement {
    sid       = "BatchOwnership"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:BatchGetItem"]
    resources = [aws_dynamodb_table.objects.arn]
  }
  statement {
    sid       = "ShipLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.requests.arn}:log-stream:*"]
  }
  # certbot --dns-route53 for the gate's own name only.
  statement {
    sid       = "AcmeFindZone"
    actions   = ["route53:ListHostedZones", "route53:GetChange"]
    resources = ["*"]
  }
  statement {
    sid       = "AcmeChallengeRecord"
    actions   = ["route53:ChangeResourceRecordSets"]
    resources = [data.aws_route53_zone.gate.arn]
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "route53:ChangeResourceRecordSetsNormalizedRecordNames"
      values   = ["_acme-challenge.${var.gate_domain}"]
    }
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "route53:ChangeResourceRecordSetsRecordTypes"
      values   = ["TXT"]
    }
  }
}

resource "aws_iam_role_policy" "gate" {
  name   = "llm-gate-secrets"
  role   = aws_iam_role.gate.id
  policy = data.aws_iam_policy_document.gate.json
}

resource "aws_iam_instance_profile" "gate" {
  name = "llm-gate-host"
  role = aws_iam_role.gate.name
}

resource "aws_instance" "gate" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = var.instance_type
  subnet_id                   = data.aws_subnet.gate.id
  vpc_security_group_ids      = [aws_security_group.gate.id]
  iam_instance_profile        = aws_iam_instance_profile.gate.name
  associate_public_ip_address = true
  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    netbird_version = var.netbird_version
    gate_domain     = var.gate_domain
  })
  user_data_replace_on_change = true
  depends_on                  = [aws_iam_role_policy.gate]

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    http_endpoint               = "enabled"
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 10
    encrypted   = true
  }

  tags = { Name = "llm-gate" }

  lifecycle {
    ignore_changes = [ami]
  }
}

resource "aws_eip" "gate" {
  domain = "vpc"
  tags   = { Name = "llm-gate" }
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_eip_association" "gate" {
  instance_id   = aws_instance.gate.id
  allocation_id = aws_eip.gate.id
}
