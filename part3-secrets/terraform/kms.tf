# One customer-managed key per service: a key policy we control and an audit trail
# (CloudTrail) of every decrypt. ~1 USD/month per key.
#
# The full policy is set by aws_kms_key_policy below, because it names the rotation
# Lambda's role, which only exists after the key (the Lambda stack needs the key ARN).
# The key starts with the admin statement only, so it never has the AWS default
# "root: kms:*" policy, not even for a moment.

locals {
  # Key admins manage the key but have no Decrypt/GenerateDataKey and no CreateGrant
  # (a grant would let them give themselves decrypt). They can still change the key
  # policy - that change is a reviewed Terraform PR and a CloudTrail event we alert on.
  # Break-glass is a second admin, so losing the Terraform role doesn't orphan the key.
  key_admin_statement = {
    Sid    = "KeyAdministration"
    Effect = "Allow"
    Principal = { AWS = [
      var.key_admin_role_arn,
      var.break_glass_role_arn,
    ] }
    Action = [
      "kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus",
      "kms:ListGrants", "kms:ListKeyPolicies", "kms:ListResourceTags",
      "kms:PutKeyPolicy", "kms:UpdateKeyDescription",
      "kms:EnableKey", "kms:DisableKey", "kms:EnableKeyRotation", "kms:RotateKeyOnDemand",
      "kms:RevokeGrant", "kms:TagResource", "kms:UntagResource",
      "kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias",
      "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    ]
    Resource = "*" # in a key policy, "*" means this key
  }

  # Use of the key is only allowed when Secrets Manager asks, for orders-api secrets.
  via_secrets_manager = {
    StringEquals = {
      "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com"
    }
    StringLike = {
      "kms:EncryptionContext:SecretARN" = "arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:${local.secret_prefix}/*"
    }
  }
}

resource "aws_kms_key" "orders" {
  description             = "orders-api secrets"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [local.key_admin_statement]
  })

  # The complete policy is managed by aws_kms_key_policy.orders.
  lifecycle {
    ignore_changes = [policy]
  }
}

resource "aws_kms_key_policy" "orders" {
  key_id = aws_kms_key.orders.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.key_admin_statement,
      {
        # orders-api (through ESO) only reads.
        Sid       = "OrdersApiDecryptViaSecretsManager"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.orders_api.arn }
        Action    = ["kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = local.via_secrets_manager
      },
      {
        # Break-glass reads, and writes the value once at bootstrap (ROTATION.md):
        # PutSecretValue on a CMK-encrypted secret needs GenerateDataKey.
        Sid       = "BreakGlassViaSecretsManager"
        Effect    = "Allow"
        Principal = { AWS = var.break_glass_role_arn }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource  = "*"
        Condition = local.via_secrets_manager
      },
      {
        # The rotation Lambda writes new versions, so it needs GenerateDataKey too.
        # Its exact role ARN is read from the deployed function (main.tf).
        Sid       = "RotationLambdaViaSecretsManager"
        Effect    = "Allow"
        Principal = { AWS = data.aws_lambda_function.rotation.role }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource  = "*"
        Condition = local.via_secrets_manager
      }
    ]
  })
}

resource "aws_kms_alias" "orders" {
  name          = "alias/secrets/orders-api"
  target_key_id = aws_kms_key.orders.key_id
}
