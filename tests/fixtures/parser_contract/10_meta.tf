# leading comment line 1

resource "aws_ebs_volume" "first" {
  encrypted = true
}

resource "aws_ebs_volume" "second" {
  # comment inside
  encrypted = false
  size      = 10
}
