resource "aws_db_instance" "db" {
  publicly_accessible = var.public
  password            = var.db_password
  interp_password     = "${var.db_password}"
  mixed               = "prefix-${var.env}"
  local_ref           = local.name
  data_ref            = data.aws_caller_identity.current.account_id
  module_ref          = module.vpc.id
}
