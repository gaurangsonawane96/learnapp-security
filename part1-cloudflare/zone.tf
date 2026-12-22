# Cloudflare config for zone learnapp.example (fictional).
# Plan: Pro. Max 20 custom WAF rules (14 used), max 2 rate limiting rules (2 used, IP counting only).
# Changes and removed rules are explained in FINDINGS.md ("Task 2").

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

  # 1 (unchanged)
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

  # 2 (was #2, narrowed) The old rule also skipped the managed rules for /api/, which let
  # the SQLi in finding #3 through. Super Bot Fight Mode stays skipped for /api/: the
  # mobile apps are automated clients and can't solve its challenges.
  rules {
    description = "Skip Super Bot Fight Mode for API (managed rules now apply)"
    expression  = "(starts_with(http.request.uri.path, \"/api/\"))"
    action      = "skip"
    action_parameters {
      phases = ["http_request_sbfm"]
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # 2b (new) Networks that sent only attack traffic in 7-13 Jul 2026 logs (findings #1-#5).
  # Temporary: review by 2026-08-15 and remove if quiet.
  rules {
    description = "Block attacker ASNs 2026-07 (review 2026-08-15)"
    expression  = "(ip.src.asnum in {64500 64501 64502 64503 64504})"
    action      = "block"
    enabled     = true
  }

  # 3 (was #3, re-enabled) xmlrpc password guessing, finding #5
  rules {
    description = "Block xmlrpc"
    expression  = "(http.request.uri.path contains \"/xmlrpc.php\")"
    action      = "block"
    enabled     = true
  }

  # 4 (was #4 + #16) okhttp only blocked outside the Android media downloader (finding #6)
  rules {
    description = "Block scripted clients and empty user agent"
    expression  = "(http.user_agent eq \"\") or (http.user_agent contains \"curl/\") or (http.user_agent contains \"Go-http-client\") or (http.user_agent contains \"python-httpx\") or (starts_with(http.user_agent, \"okhttp/\") and http.request.uri.path ne \"/api/v1/media/download\")"
    action      = "block"
    enabled     = true
  }

  # 5 (unchanged)
  rules {
    description = "Block sanctioned countries"
    expression  = "(ip.src.country in {\"KP\" \"IR\" \"SY\" \"CU\"})"
    action      = "block"
    enabled     = true
  }

  # 6 (unchanged)
  rules {
    description = "Challenge high threat score"
    expression  = "(cf.threat_score gt 30)"
    action      = "managed_challenge"
    enabled     = true
  }

  # 7 (was #7 + #8)
  rules {
    description = "Block sensitive files: dotfiles, wp-config"
    expression  = "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\") or (http.request.uri.path contains \"wp-config\")"
    action      = "block"
    enabled     = true
  }

  # 8 (unchanged)
  rules {
    description = "Allow verified bots"
    expression  = "(cf.client.bot)"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    enabled = true
  }

  # 9 (was #10 + #11 + #12, same IPs) SOC to review every 3-6 months
  rules {
    description = "Block IOC list 2025-09, 2025-12, 2026-03 (SOC review every 3-6 months)"
    expression  = "(ip.src in {198.18.0.10 198.18.0.11 198.18.0.12 198.18.1.20 198.18.1.21 198.18.2.30})"
    action      = "block"
    enabled     = true
  }

  # 10 (was #13) all methods, not only GET: the password guesses are POSTs (finding #5)
  rules {
    description = "Challenge wp-login outside office"
    expression  = "(http.request.uri.path contains \"/wp-login.php\" and not ip.src in {192.0.2.0/28})"
    action      = "managed_challenge"
    enabled     = true
  }

  # 11 (unchanged)
  rules {
    description = "Block WebDAV methods"
    expression  = "(http.request.method in {\"PROPFIND\" \"MKCOL\" \"COPY\" \"MOVE\"})"
    action      = "block"
    enabled     = true
  }

  # 12 (unchanged)
  rules {
    description = "Block legacy API v0"
    expression  = "(starts_with(http.request.uri.path, \"/api/v0/\"))"
    action      = "block"
    enabled     = true
  }

  # 13 (was #18) also block PHP in the WordPress uploads folder (web shell, finding #1)
  rules {
    description = "Block PHP outside WordPress and in WordPress uploads"
    expression  = "(lower(http.request.uri.path) contains \".php\" and (not starts_with(http.request.uri.path, \"/blog/\") or starts_with(http.request.uri.path, \"/blog/wp-content/uploads/\")))"
    action      = "block"
    enabled     = true
  }

  # Removed: #17 (disabled, still used a slot). Old #2 narrowed (see rule 2 above).
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id     = var.zone_id
  name        = "learnapp rate limits"
  description = "Rate limiting rules"
  kind        = "zone"
  phase       = "http_ratelimit"

  # Raised from 30 to 100: a school NAT (40+ students) was hitting 429 (finding #7)
  rules {
    description = "Login rate limit"
    expression  = "(starts_with(http.request.uri.path, \"/api/v1/auth/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 100
      mitigation_timeout  = 600
    }
    enabled = true
  }

  # New: voucher guessing (finding #4, Task 3)
  rules {
    description = "Voucher check rate limit"
    expression  = "(http.request.uri.path eq \"/api/v2/vouchers/check\")"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 5
      mitigation_timeout  = 600
    }
    enabled = true
  }
}
