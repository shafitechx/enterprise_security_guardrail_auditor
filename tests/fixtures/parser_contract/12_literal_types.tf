resource "aws_ebs_volume" "types" {
  b_true      = true
  b_false     = false
  b_str_true  = "true"
  n_int       = 22
  n_str       = "22"
  n_float     = 1.5
  n_neg       = -1
  s_minus_one = "-1"
  null_val    = null
  empty_str   = ""
  escaped     = "a\"b"
  nested_obj  = { k = "v", n = 1 }
  tags = {
    Name = "x"
  }
}
