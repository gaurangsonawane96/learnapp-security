# Role for the orders-api service account. Used by the namespaced SecretStore
# (External Secrets authenticates as this service account), so only orders-api's
# own identity can fetch orders-api's secret.

resource "aws_iam_role" "orders_api" {
  name = "orders-api"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Federated = var.eks_oidc_provider_arn }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            # Token was issued for AWS STS ...
            "${var.eks_oidc_issuer}:aud" = "sts.amazonaws.com"
            # ... to exactly this service account in exactly this namespace.
            # Without "sub", every pod in the cluster could assume this role.
            "${var.eks_oidc_issuer}:sub" = "system:serviceaccount:${var.namespace}:${var.service_account}"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "orders_api_read_secret" {
  name = "read-orders-db-secret"
  role = aws_iam_role.orders_api.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadOwnSecretOnly"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
        Resource = aws_secretsmanager_secret.orders_db.arn # one secret, not prod/*
      },
      {
        Sid      = "DecryptOnlyThroughSecretsManager"
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = aws_kms_key.orders.arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com"
          }
        }
      }
    ]
  })
}
