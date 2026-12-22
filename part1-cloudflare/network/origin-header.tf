# Proof that a request came through OUR Cloudflare zone, not just any Cloudflare IP.
# Cloudflare sets the header after the WAF; the ALB only forwards requests that carry it.
# ingress-nginx strips it before the app (../NETWORK.md), so the app never sees or logs it.

resource "cloudflare_ruleset" "origin_header" {
  zone_id     = var.zone_id
  name        = "origin verify header"
  description = "Add X-Origin-Verify to requests sent to the API origin"
  kind        = "zone"
  phase       = "http_request_late_transform"

  # admin is included while it still shares the ALB (until it moves to the tunnel in
  # rollout phase 3); without it, enforcing the header would lock support staff out.
  rules {
    description = "Set X-Origin-Verify for hosts behind the public ALB"
    expression  = "(http.host in {\"api.learnapp.example\" \"admin.learnapp.example\"})"
    action      = "rewrite"
    action_parameters {
      headers {
        name      = "X-Origin-Verify"
        operation = "set" # overwrites any value a client sends
        value     = var.origin_verify_secret
      }
    }
    enabled = true
  }

  # The rotation job changes the value through the Cloudflare API (NETWORK.md).
  lifecycle {
    ignore_changes = [rules]
  }
}

# Cloudflare must check the origin certificate (was "full"), so nobody in
# between can pretend to be the ALB and read the header.
resource "cloudflare_zone_settings_override" "tls" {
  zone_id = var.zone_id
  settings {
    ssl             = "strict"
    min_tls_version = "1.2"
  }
}

# Assumption: the HTTPS listener is managed in Terraform and its default action
# is a fixed 403. If the AWS Load Balancer Controller owns it, the same check goes
# into the Ingress annotation alb.ingress.kubernetes.io/conditions.
resource "aws_lb_listener_rule" "require_origin_header" {
  listener_arn = var.alb_https_listener_arn
  priority     = 1

  action {
    type             = "forward"
    target_group_arn = var.ingress_target_group_arn
  }

  # During rotation the script sets two values (old OR new) so nothing breaks.
  condition {
    http_header {
      http_header_name = "X-Origin-Verify"
      values           = [var.origin_verify_secret]
    }
  }

  lifecycle {
    ignore_changes = [condition]
  }
}
