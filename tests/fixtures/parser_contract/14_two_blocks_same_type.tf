resource "aws_iam_role" "r" {
  name               = "r"
  assume_role_policy = "{}"
  inline_policy {
    name   = "p1"
    policy = "{}"
  }
}
resource "aws_iam_role" "no_inline" {
  name = "no_inline"
}
