resource "aws_iam_policy" "je_object" {
  name = "je_object"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      },
    ]
  })
}
resource "aws_iam_policy" "je_list_action" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "*"]
      Resource = ["*"]
    }]
  })
}
resource "aws_iam_policy" "je_single_statement" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = { Effect = "Allow", Action = "*", Resource = "*" }
  })
}
resource "aws_iam_policy" "je_with_var" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = var.arn
    }]
  })
}
resource "aws_iam_policy" "je_quoted_keys" {
  policy = jsonencode({
    "Version" : "2012-10-17",
    "Statement" : [{ "Effect" : "Allow", "Action" : "*", "Resource" : "*" }]
  })
}
resource "aws_iam_policy" "je_for_expr" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [for a in var.actions : { Effect = "Allow", Action = a, Resource = "*" }]
  })
}
resource "aws_iam_policy" "json_string" {
  policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}
resource "aws_iam_policy" "data_doc" {
  policy = data.aws_iam_policy_document.x.json
}
resource "aws_iam_policy" "file_fn" {
  policy = file("policy.json")
}
