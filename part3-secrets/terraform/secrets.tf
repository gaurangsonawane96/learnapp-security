# The secret is defined here; its value is not. No password ever goes through
# Terraform state or Git. Bootstrap (one-off) and rotation are in ../ROTATION.md.
#
# Value format expected by the multi-user rotation Lambda:
# {"engine":"postgres","host":"...","port":5432,"dbname":"orders",
#  "username":"orders_app","password":"...","masterarn":"<RDS master secret ARN>"}

resource "aws_secretsmanager_secret" "orders_db" {
  name                    = "${local.secret_prefix}/db"
  description             = "orders-api Aurora credentials (alternating users orders_app / orders_app_clone)"
  kms_key_id              = aws_kms_key.orders.arn
  recovery_window_in_days = 30
}

# Even a principal with broad secretsmanager and kms permissions (an account admin)
# can't read or change the value. Only the identities that need it.
resource "aws_secretsmanager_secret_policy" "orders_db" {
  secret_arn = aws_secretsmanager_secret.orders_db.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "OnlyOrdersApiRotationAndBreakGlassRead"
        Effect    = "Deny"
        Principal = "*"
        Action    = "secretsmanager:GetSecretValue"
        Resource  = "*"
        Condition = {
          ArnNotLike = {
            "aws:PrincipalArn" = [
              aws_iam_role.orders_api.arn,
              data.aws_lambda_function.rotation.role,
              var.break_glass_role_arn,
            ]
          }
        }
      },
      {
        # Values are only written by rotation, or once at bootstrap through break-glass.
        Sid       = "OnlyRotationAndBreakGlassWrite"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["secretsmanager:PutSecretValue", "secretsmanager:UpdateSecretVersionStage"]
        Resource  = "*"
        Condition = {
          ArnNotLike = {
            "aws:PrincipalArn" = [
              data.aws_lambda_function.rotation.role,
              var.break_glass_role_arn,
            ]
          }
        }
      }
    ]
  })
}
