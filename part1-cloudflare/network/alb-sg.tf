# Security groups after the change. AWS provider ~> 5.0. Validate-only, nothing is applied.
# Design and trade-offs: ../NETWORK.md

# Cloudflare publishes its edge ranges; the provider reads them at plan time,
# so the list stays current without hand edits.
data "cloudflare_ip_ranges" "cloudflare" {}

resource "aws_security_group" "alb_public" {
  name        = "alb-public"
  description = "Public ALB for k8s ingress - Cloudflare edge only"
  vpc_id      = var.vpc_id

  # Was 0.0.0.0/0. Only Cloudflare can connect now. The X-Origin-Verify header
  # check on the listener (alb-origin-check.tf) proves it is OUR zone.
  ingress {
    description      = "HTTPS from Cloudflare edge"
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = data.cloudflare_ip_ranges.cloudflare.ipv4_cidr_blocks
    ipv6_cidr_blocks = data.cloudflare_ip_ranges.cloudflare.ipv6_cidr_blocks
  }

  # Was all traffic to 0.0.0.0/0. The ALB only forwards to targets in the VPC.
  egress {
    description = "To ingress targets in the VPC"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

# Applies to the rebuilt blog VM (the current one is compromised, see FINDINGS.md #1).
# No inbound rules at all: traffic arrives through the Cloudflare Tunnel, which
# cloudflared opens outbound. SSH for the agency goes through Access or SSM.
resource "aws_security_group" "wp_blog" {
  name        = "wp-blog"
  description = "WordPress marketing blog - no inbound, tunnel only"
  vpc_id      = var.vpc_id

  egress {
    description = "cloudflared to Cloudflare edge (QUIC)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "cloudflared to Cloudflare edge (HTTP/2 fallback)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTPS: WordPress/plugin updates, Cloudflare API, SSM"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
