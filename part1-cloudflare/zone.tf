# Cloudflare config for zone learnapp.example (fictional).
# Plan: Pro. Max 20 custom WAF rules (18 used), max 2 rate limiting rules (1 used, IP counting only).

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "zone_id" {
  type        = string
  description = "Cloudflare zone id of learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

resource "cloudflare_ruleset" "custom_waf" {
  zone_id     = var.zone_id
  name        = "learnapp custom WAF"
  description = "Custom firewall rules"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  # 1
  rules {
    description = "Allow office IPs to WordPress admin"
    expression  = "(http.request.uri.path contains \"/blog/wp-admin\" and ip.src in {192.0.2.0/28})"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # 2
  rules {
    description = "Skip WAF for API"
    expression  = "(starts_with(http.request.uri.path, \"/api/\"))"
    action      = "skip"
    action_parameters {
      phases = ["http_request_firewall_managed", "http_request_sbfm"]
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # 3
  rules {
    description = "Block xmlrpc"
    expression  = "(http.request.uri.path contains \"/xmlrpc.php\")"
    action      = "block"
    enabled     = false # disabled 2026-06-26: "marketing plugin needs it", ticket pending
  }

  # 4
  rules {
    description = "Block scripted clients: okhttp, curl, Go"
    expression  = "(starts_with(http.user_agent, \"okhttp/\")) or (http.user_agent contains \"curl/\") or (http.user_agent contains \"Go-http-client\")"
    action      = "block"
    enabled     = true
  }

  # 5
  rules {
    description = "Block sanctioned countries"
    expression  = "(ip.src.country in {\"KP\" \"IR\" \"SY\" \"CU\"})"
    action      = "block"
    enabled     = true
  }

  # 6
  rules {
    description = "Challenge high threat score"
    expression  = "(cf.threat_score gt 30)"
    action      = "managed_challenge"
    enabled     = true
  }

  # 7
  rules {
    description = "Block dotfiles"
    expression  = "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\")"
    action      = "block"
    enabled     = true
  }

  # 8
  rules {
    description = "Block wp-config probes"
    expression  = "(http.request.uri.path contains \"wp-config\")"
    action      = "block"
    enabled     = true
  }

  # 9
  rules {
    description = "Allow verified bots"
    expression  = "(cf.client.bot)"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    enabled = true
  }

  # 10
  rules {
    description = "Block old IOC list 2025-09"
    expression  = "(ip.src in {198.18.0.10 198.18.0.11 198.18.0.12})"
    action      = "block"
    enabled     = true
  }

  # 11
  rules {
    description = "Block old IOC list 2025-12"
    expression  = "(ip.src in {198.18.1.20 198.18.1.21})"
    action      = "block"
    enabled     = true
  }

  # 12
  rules {
    description = "Block old IOC list 2026-03"
    expression  = "(ip.src in {198.18.2.30})"
    action      = "block"
    enabled     = true
  }

  # 13
  rules {
    description = "Challenge wp-login outside office"
    expression  = "(http.request.uri.path contains \"/wp-login.php\" and not ip.src in {192.0.2.0/28} and http.request.method eq \"GET\")"
    action      = "managed_challenge"
    enabled     = true
  }

  # 14
  rules {
    description = "Block WebDAV methods"
    expression  = "(http.request.method in {\"PROPFIND\" \"MKCOL\" \"COPY\" \"MOVE\"})"
    action      = "block"
    enabled     = true
  }

  # 15
  rules {
    description = "Block legacy API v0"
    expression  = "(starts_with(http.request.uri.path, \"/api/v0/\"))"
    action      = "block"
    enabled     = true
  }

  # 16
  rules {
    description = "Block empty user agent"
    expression  = "(http.user_agent eq \"\")"
    action      = "block"
    enabled     = true
  }

  # 17
  rules {
    description = "Temp: block scraper 2026-04"
    expression  = "(ip.src.asnum eq 64999)"
    action      = "block"
    enabled     = false
  }

  # 18
  rules {
    description = "Block PHP outside WordPress"
    expression  = "(http.request.uri.path contains \".php\" and not starts_with(http.request.uri.path, \"/blog/\"))"
    action      = "block"
    enabled     = true
  }
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id     = var.zone_id
  name        = "learnapp rate limits"
  description = "Rate limiting rules"
  kind        = "zone"
  phase       = "http_ratelimit"

  rules {
    description = "Login rate limit"
    expression  = "(starts_with(http.request.uri.path, \"/api/v1/auth/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 30
      mitigation_timeout  = 600
    }
    enabled = true
  }
}
