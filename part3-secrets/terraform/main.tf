# Working example for orders-api: secret storage, pod access, CI access, rotation.
# Design: ../DESIGN.md. Rotation steps: ../ROTATION.md.

locals {
  secret_prefix       = "prod/orders-api"
  rotation_stack_name = "orders-db-rotation"
}

# Existing Aurora cluster (not managed here).
# Assumption: its master password is managed by RDS in Secrets Manager
# (manage_master_user_password = true). The rotation Lambda uses that secret to
# create/alter the two app users. If the master password is set by hand instead,
# put it in its own secret and pass that ARN to the rotation stack.
data "aws_rds_cluster" "orders" {
  cluster_identifier = var.rds_cluster_identifier
}

# The rotation Lambda's IAM role is created by the CloudFormation stack with a
# generated (and possibly truncated) name, so it is read from the deployed function
# instead of guessed from a name pattern. Used in the key and secret policies.
data "aws_lambda_function" "rotation" {
  function_name = "orders-db-rotation"
  depends_on    = [aws_serverlessapplicationrepository_cloudformation_stack.orders_db_rotation]
}
