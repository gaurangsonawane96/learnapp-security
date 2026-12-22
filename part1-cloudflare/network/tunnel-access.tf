# Staff and blog paths: Cloudflare Tunnel (no inbound ports) + Cloudflare Access
# (Google Workspace login with 2-step verification). Free Zero Trust tier, 12 staff.
#
# Two tunnels, not one: a token stolen from the blog VM can't be used to serve admin.

# --- admin.learnapp.example -> admin-tool in EKS -----------------------------

resource "cloudflare_zero_trust_tunnel_cloudflared" "admin" {
  account_id = var.account_id
  name       = "eks-admin"
  secret     = var.admin_tunnel_secret
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "admin" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.admin.id

  config {
    ingress_rule {
      hostname = "admin.learnapp.example"
      service  = "http://admin-tool.admin.svc.cluster.local:80"
    }
    ingress_rule {
      service = "http_status:404"
    }
  }
}

resource "cloudflare_record" "admin" {
  zone_id = var.zone_id
  name    = "admin"
  type    = "CNAME"
  content = cloudflare_zero_trust_tunnel_cloudflared.admin.cname
  proxied = true
}

resource "cloudflare_zero_trust_access_application" "admin" {
  zone_id          = var.zone_id
  name             = "admin-tool"
  domain           = "admin.learnapp.example"
  type             = "self_hosted"
  session_duration = "8h"
  allowed_idps     = [var.google_workspace_idp_id]
}

resource "cloudflare_zero_trust_access_policy" "admin_staff" {
  zone_id        = var.zone_id
  application_id = cloudflare_zero_trust_access_application.admin.id
  name           = "Staff with Google Workspace"
  precedence     = 1
  decision       = "allow"

  include {
    email_domain = [var.staff_email_domain]
  }

  # Must have logged in through Google Workspace, where 2-step verification is enforced.
  require {
    login_method = [var.google_workspace_idp_id]
  }
}

# --- www.learnapp.example/blog -> WordPress VM ------------------------------

resource "cloudflare_zero_trust_tunnel_cloudflared" "blog" {
  account_id = var.account_id
  name       = "wp-blog"
  secret     = var.blog_tunnel_secret
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "blog" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.blog.id

  config {
    ingress_rule {
      hostname = "www.learnapp.example"
      path     = "^/blog/"
      service  = "http://localhost:80" # cloudflared runs on the VM itself
      # Assumption (CONTEXT): www only serves /blog/*. Anything else gets the 404 below.
    }
    ingress_rule {
      service = "http_status:404"
    }
  }
}

resource "cloudflare_record" "www" {
  zone_id = var.zone_id
  name    = "www"
  type    = "CNAME"
  content = cloudflare_zero_trust_tunnel_cloudflared.blog.cname
  proxied = true
}

# Public blog pages stay public; only the WordPress login and admin need staff SSO.
# Replaces WAF rule #1 (office skip) and #10 (wp-login challenge) once rolled out.
resource "cloudflare_zero_trust_access_application" "blog_admin" {
  zone_id          = var.zone_id
  name             = "wordpress-admin"
  type             = "self_hosted"
  session_duration = "8h"
  allowed_idps     = [var.google_workspace_idp_id]

  destinations {
    uri = "www.learnapp.example/blog/wp-admin"
  }
  destinations {
    uri = "www.learnapp.example/blog/wp-login.php"
  }
}

# Public WordPress plugins call /blog/wp-admin/admin-ajax.php from visitors' browsers.
# A more specific Access app with a bypass policy keeps that working.
resource "cloudflare_zero_trust_access_application" "blog_admin_ajax" {
  zone_id = var.zone_id
  name    = "wordpress-admin-ajax"
  type    = "self_hosted"

  destinations {
    uri = "www.learnapp.example/blog/wp-admin/admin-ajax.php"
  }
}

resource "cloudflare_zero_trust_access_policy" "blog_admin_ajax_bypass" {
  zone_id        = var.zone_id
  application_id = cloudflare_zero_trust_access_application.blog_admin_ajax.id
  name           = "Public AJAX for blog plugins"
  precedence     = 1
  decision       = "bypass"

  include {
    everyone = true
  }
}

resource "cloudflare_zero_trust_access_policy" "blog_admin_staff" {
  zone_id        = var.zone_id
  application_id = cloudflare_zero_trust_access_application.blog_admin.id
  name           = "Staff with Google Workspace"
  precedence     = 1
  decision       = "allow"

  include {
    email_domain = [var.staff_email_domain]
  }

  require {
    login_method = [var.google_workspace_idp_id]
  }
}
