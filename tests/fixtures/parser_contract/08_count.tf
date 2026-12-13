resource "aws_db_instance" "cond" {
  count               = var.create ? 1 : 0
  publicly_accessible = true
}
resource "aws_db_instance" "zero" {
  count               = 0
  publicly_accessible = true
}
resource "aws_db_instance" "one" {
  count               = 1
  publicly_accessible = true
}
resource "aws_db_instance" "quoted_count" {
  count = "1"
}
