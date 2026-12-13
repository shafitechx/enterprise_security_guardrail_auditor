resource "aws_db_instance" "broken" {
  password = "SuperSecretFakeValue123"
  publicly_accessible = = true
