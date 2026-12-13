resource "aws_security_group" "lists" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0", var.extra_cidr]
  }
  tags_list = []
}
