# GitHub Actions gets short-lived credentials through OIDC. Replaces the IAM user
# gha-deploy and its 2023 access key (FINDINGS.md B-E). Argo CD deploys from Git,
# so CI only needs to push an image: no Secrets Manager, no EKS.

# One per account. If it already exists, import it instead of creating a second one.
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  # thumbprint_list left out: AWS validates GitHub's certificate against its own
  # trusted CAs for this provider.
}

resource "aws_iam_role" "gha_push_orders_api" {
  name                 = "gha-push-orders-api"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
            # Exact match, no wildcard: only jobs that run in the "production"
            # environment of this repo. That environment must have a deployment
            # branch policy "main only" (GitHub repo settings), so PRs and other
            # branches can't use it. No required reviewers: the image goes to
            # staging; the human review is the promotion PR to production.
            "token.actions.githubusercontent.com:sub" = "repo:${var.github_repo}:environment:${var.github_environment}"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "gha_push_orders_api" {
  name = "push-orders-api-image"
  role = aws_iam_role.gha_push_orders_api.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # This action has no resource-level permissions; "*" is required.
        Sid      = "EcrLogin"
        Effect   = "Allow"
        Action   = "ecr:GetAuthorizationToken"
        Resource = "*"
      },
      {
        Sid    = "PushOrdersApiOnly"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:InitiateLayerUpload",
          "ecr:UploadLayerPart",
          "ecr:CompleteLayerUpload",
          "ecr:PutImage",
        ]
        Resource = "arn:aws:ecr:${var.region}:${var.account_id}:repository/orders-api"
      }
    ]
  })
}
