# GuardRail fixture: ambiguous.tf
# Forms that cannot be decided statically (REQUIREMENTS 16.1): var references, conditional count, for_each,
# dynamic "ingress", an unsupported jsonencode form, aws_security_group_rule, aws_iam_role inline_policy and a
# data.aws_iam_policy_document reference. No secret literals.

variable "public" {}
variable "create_volume" {}
variable "regions" {}
variable "ingress_rules" {}
variable "actions" {}
variable "env" {}
variable "bucket_name" {}
variable "db_password" {}

data "aws_iam_policy_document" "app" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::guardrail-ambiguous/*"]
  }
}

resource "aws_security_group" "dynamic_rules" {
  name = "dynamic-rules"

  dynamic "ingress" {
    for_each = var.ingress_rules
    content {
      protocol    = ingress.value.protocol
      from_port   = ingress.value.port
      to_port     = ingress.value.port
      cidr_blocks = ingress.value.cidrs
    }
  }
}

resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.dynamic_rules.id
}

resource "aws_iam_policy" "generated" {
  name = "generated"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [for a in var.actions : { Effect = "Allow", Action = a, Resource = "*" }]
  })
}

resource "aws_iam_policy" "from_document" {
  name   = "from-document"
  policy = data.aws_iam_policy_document.app.json
}

resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"

  inline_policy {
    name   = "inline"
    policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
  }
}

resource "aws_db_instance" "maybe_public" {
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  password            = "${var.db_password}"
  publicly_accessible = var.public
}

resource "aws_ebs_volume" "conditional" {
  count             = var.create_volume ? 1 : 0
  availability_zone = "eu-west-1a"
  size              = 20
  encrypted         = true
}

resource "aws_cloudtrail" "per_region" {
  for_each       = var.regions
  name           = each.key
  s3_bucket_name = "guardrail-ambiguous"
  enable_logging = true
}

resource "aws_s3_bucket" "env_logs" {
  bucket = "${var.env}-logs"
}

resource "aws_s3_bucket_public_access_block" "orphan" {
  bucket                  = "prod-logs"
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "unresolved" {
  bucket = var.bucket_name
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
