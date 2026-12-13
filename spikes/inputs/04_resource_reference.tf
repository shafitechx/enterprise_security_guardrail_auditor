resource "aws_s3_bucket" "x" {
  bucket = "my-literal-bucket"
}
resource "aws_s3_bucket_public_access_block" "x" {
  bucket                  = aws_s3_bucket.x.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_acl" "x" {
  bucket = aws_s3_bucket.x.bucket
  acl    = "private"
}
resource "aws_s3_bucket_acl" "literal" {
  bucket = "my-literal-bucket"
  acl    = "public-read"
}
