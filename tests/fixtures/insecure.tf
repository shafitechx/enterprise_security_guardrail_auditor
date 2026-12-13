# GuardRail fixture: insecure.tf
# Every seeded control FAILs at least once under AWS-PRODUCTION (REQUIREMENTS 16.1).
# Secrets are fake: the AWS documented example key ID and an obviously fake password.
# TODO remove leaked key: AKIAIOSFODNN7EXAMPLE

resource "aws_security_group" "ssh_open" {
  name = "ssh-open"

  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "all_open" {
  name = "all-open"

  ingress {
    protocol         = "-1"
    from_port        = 0
    to_port          = 0
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_iam_policy" "admin" {
  name   = "admin"
  policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}

resource "aws_db_instance" "public_db" {
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  username            = "admin"
  password            = "hunter2-fake-insecure"
  publicly_accessible = true
}

resource "aws_ebs_volume" "unencrypted" {
  availability_zone = "eu-west-1a"
  size              = 20
}

resource "aws_s3_bucket" "public" {
  bucket = "guardrail-insecure-public"
  acl    = "public-read"
}

resource "aws_s3_bucket" "assets" {
  bucket = "guardrail-insecure-assets"
}

resource "aws_s3_bucket_public_access_block" "assets" {
  bucket                  = aws_s3_bucket.assets.bucket
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = true
}

resource "aws_s3_bucket_acl" "assets" {
  bucket = aws_s3_bucket.assets.id
  acl    = "public-read-write"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "assets" {
  bucket = "guardrail-insecure-assets"
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_cloudtrail" "trail" {
  name           = "trail"
  s3_bucket_name = "guardrail-insecure-assets"
  enable_logging = false
}
