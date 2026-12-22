variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "account_id" {
  type    = string
  default = "111122223333"
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the IAM OIDC provider of the EKS cluster"
  type        = string
  default     = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "eks_oidc_issuer" {
  description = "EKS OIDC issuer host/path, without https://"
  type        = string
  default     = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "github_repo" {
  type    = string
  default = "learnapp/platform-gitops"
}

# Was rds_instance_identifier. The app connects to orders-db.cluster-xyz..., which is an
# Aurora cluster endpoint, so this is treated as an Aurora cluster (FINDINGS.md).
variable "rds_cluster_identifier" {
  type    = string
  default = "orders-db"
}

variable "namespace" {
  description = "Kubernetes namespace of orders-api"
  type        = string
  default     = "orders"
}

variable "service_account" {
  description = "Kubernetes service account of orders-api (also used by its SecretStore)"
  type        = string
  default     = "orders-api"
}

variable "github_environment" {
  description = "GitHub environment allowed to push images (deployment branch policy: main only)"
  type        = string
  default     = "production"
}

variable "key_admin_role_arn" {
  description = "Role that runs Terraform. Manages the KMS key but can't decrypt with it."
  type        = string
  default     = "arn:aws:iam::111122223333:role/platform-terraform"
}

variable "break_glass_role_arn" {
  description = "Emergency role (MFA, alerted on use). Only human path to read the secret."
  type        = string
  default     = "arn:aws:iam::111122223333:role/break-glass"
}

variable "db_subnet_ids" {
  description = "Private subnets the rotation Lambda runs in (must reach the DB and Secrets Manager)"
  type        = list(string)
  default     = ["subnet-0aaa1111bbbb2222c", "subnet-0ddd3333eeee4444f"]
}

variable "rotation_lambda_sg_id" {
  description = "Security group for the rotation Lambda, allowed to 5432 on the DB"
  type        = string
  default     = "sg-0123456789abcdef0"
}
