# Working example for orders-api: secret storage, pod access, CI access, rotation.
# Design: ../DESIGN.md. Rotation steps: ../ROTATION.md.

locals {
  secret_prefix = "prod/orders-api"
  # Name prefix of the IAM role the rotation Lambda stack creates. The Serverless
  # Application Repository prefixes the stack name with "serverlessrepo-", and
  # CloudFormation names the role "<stack name>-<logical id>-<random>".
  # Used to allow only that role in the key and secret policies.
  rotation_stack_name    = "orders-db-rotation"
  rotation_role_arn_like = "arn:aws:iam::${var.account_id}:role/serverlessrepo-${local.rotation_stack_name}-*"
}

# Existing Aurora cluster (not managed here). Master password is managed by RDS in
# Secrets Manager (manage_master_user_password); the rotation Lambda uses it to
# create/alter the two app users.
data "aws_rds_cluster" "orders" {
  cluster_identifier = var.rds_cluster_identifier
}
