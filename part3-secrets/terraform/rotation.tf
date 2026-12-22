# Alternating-users rotation (AWS "multi-user" Lambda for PostgreSQL).
# Each run changes the password of the user NOT currently in use (orders_app or
# orders_app_clone) and then makes it current. The previous user keeps working
# until the next rotation, so pods that still hold it don't fail. ../ROTATION.md

resource "aws_serverlessapplicationrepository_cloudformation_stack" "orders_db_rotation" {
  name           = local.rotation_stack_name
  application_id = "arn:aws:serverlessrepo:us-east-1:297356227824:applications/SecretsManagerRDSPostgreSQLRotationMultiUser"
  # TODO before applying: pin semantic_version to the version tested in staging.
  capabilities = ["CAPABILITY_IAM", "CAPABILITY_RESOURCE_POLICY"]

  parameters = {
    functionName          = "orders-db-rotation"
    endpoint              = "https://secretsmanager.${var.region}.amazonaws.com"
    kmsKeyArn             = aws_kms_key.orders.arn
    masterSecretArn       = data.aws_rds_cluster.orders.master_user_secret[0].secret_arn
    masterSecretKmsKeyArn = data.aws_rds_cluster.orders.master_user_secret[0].kms_key_id
    vpcSubnetIds          = join(",", var.db_subnet_ids)
    vpcSecurityGroupIds   = var.rotation_lambda_sg_id
  }
}

resource "aws_secretsmanager_secret_rotation" "orders_db" {
  secret_id           = aws_secretsmanager_secret.orders_db.id
  rotation_lambda_arn = aws_serverlessapplicationrepository_cloudformation_stack.orders_db_rotation.outputs["RotationLambdaARN"]

  # Don't rotate on creation: the secret has no value until the one-off bootstrap.
  rotate_immediately = false

  rotation_rules {
    automatically_after_days = 30
  }
}
