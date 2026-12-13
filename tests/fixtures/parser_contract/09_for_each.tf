resource "aws_db_instance" "fe_set" {
  for_each            = toset(["a", "b"])
  publicly_accessible = true
}
resource "aws_db_instance" "fe_var" {
  for_each = var.dbs
}
resource "aws_db_instance" "fe_map" {
  for_each = { a = 1, b = 2 }
}
