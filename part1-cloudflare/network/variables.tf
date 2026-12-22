variable "vpc_id" {
  type    = string
  default = "vpc-0abc1234def567890"
}

variable "vpc_cidr" {
  type        = string
  description = "VPC range. ALB only needs to reach targets inside it."
  default     = "10.0.0.0/16"
}

variable "zone_id" {
  type        = string
  description = "Cloudflare zone id of learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

variable "account_id" {
  type        = string
  description = "Cloudflare account id (Zero Trust)"
  default     = "abcdef0123456789abcdef0123456789"
}

variable "alb_https_listener_arn" {
  type        = string
  description = "HTTPS listener of the public ALB. Its default action must be a fixed 403."
  default     = "arn:aws:elasticloadbalancing:eu-central-1:111122223333:listener/app/k8s-public-ingress/0123456789abcdef/0123456789abcdef"
}

variable "ingress_target_group_arn" {
  type        = string
  description = "Target group of ingress-nginx behind the public ALB"
  default     = "arn:aws:elasticloadbalancing:eu-central-1:111122223333:targetgroup/k8s-ingress-nginx/0123456789abcdef"
}

# Set only at first creation. After that the rotation job owns the value
# (NETWORK.md "Rotating the header", and lifecycle.ignore_changes).
variable "origin_verify_secret" {
  type        = string
  description = "Initial X-Origin-Verify value (openssl rand -hex 32), from Secrets Manager"
  sensitive   = true
}

variable "admin_tunnel_secret" {
  type        = string
  description = "Base64 tunnel secret for the admin tunnel (cloudflared in EKS)"
  sensitive   = true
}

variable "blog_tunnel_secret" {
  type        = string
  description = "Base64 tunnel secret for the blog tunnel (cloudflared on the blog VM)"
  sensitive   = true
}

variable "google_workspace_idp_id" {
  type        = string
  description = "Id of the Google Workspace login method already set up in Cloudflare Zero Trust"
  default     = "00000000-0000-0000-0000-000000000000"
}

variable "staff_email_domain" {
  type    = string
  default = "learnapp.example"
}
