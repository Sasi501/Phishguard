# OCI05 — Oracle Cloud Infrastructure Provisioning & Backend Deployment

Date: 2026-12-14 · Verdict: **BLOCKED — infrastructure access unavailable**

## Blocker (exact)

This session has **no Oracle Cloud access**:

- `oci` CLI: **not installed** (`oci: command not found`)
- `~/.oci/` config directory: **absent** — no API key, tenancy OCID, user OCID,
  or region configured
- No SSH credentials/host for any existing OCI instance
- No compartment/tenancy identifiers provided by the user

Per the milestone restrictions, I cannot request passwords, OTPs, card
details, or private keys through chat, and I will not provision paid
resources. All Steps 1–4 therefore stop at the access boundary.

## What was verified locally (pre-deployment readiness)

| Prerequisite | Status |
|--------------|--------|
| OCI01 audit | CONDITIONAL PASS — findings documented |
| OCI02 ARM64 compat | CONDITIONAL PASS — 162/162 deps have aarch64 wheels; no runtime ARM test yet |
| OCI03 Docker artifacts | CONDITIONAL PASS — compose/Dockerfiles/Caddyfile/manifest authored; **never built** |
| OCI04 security | READY FOR PRIVATE CLOUD DEPLOYMENT (conditional) — 2 release-blockers fixed (CORS env, scan semaphore); container tests pending |
| Unresolved release-blocking issues | None known in code; **all image-level verification outstanding** |

## Minimal manual steps required from the user

### A. Provide OCI access (pick one)

1. **OCI CLI on this machine** (preferred for me to execute Steps 1–4):
   ```powershell
   # install: winget install Oracle.OCICLI  (or download from oracle.com)
   oci setup config          # interactive — you enter tenancy/user OCIDs + API key
   ```
   Then tell me the **compartment OCID** and confirm region `ap-hyderabad-1`.

2. **Or run the provisioning yourself** using the runbook below and paste
   outputs; I will verify each step's evidence.

### B. What I need confirmed before any `oci` command runs

- Tenancy home region (is it `ap-hyderabad-1`? A1 capacity is per-AD)
- Compartment OCID for resources
- That the account is on **Always Free** (no upgrade)
- A domain name for TLS (or defer TLS → private SSH-tunnel access only)

## Provisioning runbook (manual path, Always Free only)

```bash
# ── 1. Verify free-tier limits FIRST (never assume) ──
oci limits resource-availability --compartment-id <COMPARTMENT> \
  --service-name compute --limit-name standard-a1-core-count
oci limits resource-availability --compartment-id <COMPARTMENT> \
  --service-name compute --limit-name standard-a1-memory-count
# Expect: 4 OCPU / 24 GB total Always Free A1 (verify live values!)

# ── 2. Launch VM.Standard.A1.Flex — 2 OCPU / 12 GB ──
#   Shape: VM.Standard.A1.Flex, 2 OCPU, 12 GB
#   Image: Ubuntu 24.04 aarch64 (Always Free eligible)
#   Boot volume: 50 GB (within 200 GB free block storage)
#   VCN: default or new; NSG/Security List: ingress ONLY 22 (your IP),
#        80+443 only if TLS enabled later. NO other ports.
oci compute instance launch ...   # see docs.oracle.com CLI reference

# ── 3. Server hardening (on the VM) ──
ssh ubuntu@<VM_PUBLIC_IP>
sudo apt-get update && sudo apt-get upgrade -y
sudo adduser deploy && sudo usermod -aG docker deploy
# SSH: key-only auth already default on Ubuntu images; disable password:
sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo systemctl restart ssh
# Docker:
curl -fsSL https://get.docker.com | sudo sh
sudo curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# UFW: allow only SSH (+80/443 when TLS enabled)
sudo ufw allow OpenSSH && sudo ufw enable
# Block metadata/metadata-adjacent egress is handled by app SSRF pinning;
# OCI metadata 169.254.169.254 is already blocked by netsec/pinning.py

# ── 4. Deploy ──
git clone <repo-url> phishguard && cd phishguard/phishguard/deploy/oci
cp .env.example .env   # fill secrets (openssl rand -hex 32)
docker compose up -d --build          # ~10–20 min first build on 2 OCPU
docker compose ps                     # all healthy
curl http://127.0.0.1:8080/api/health/
# Access privately: ssh -L 8080:127.0.0.1:8080 ubuntu@<IP>
# TLS public: set DOMAIN in .env, open 80/443 in NSG, then
#   docker compose --profile tls up -d
```

## Cost compliance statement

- Target shape `VM.Standard.A1.Flex` 2 OCPU/12 GB is within published
  Always Free allowance (**subject to live limit verification — Step 1
  above is mandatory before launch**).
- Block storage 50 GB boot volume within 200 GB free total.
- No paid services, no account upgrade, no billing changes will be made.
- Estimated recurring cost if limits hold: **₹0**. If A1 capacity is
  unavailable in Hyderabad, options are: retry other ADs in the same region,
  another free region (requires tenancy home-region check), or wait —
  **no paid substitute will be created without explicit approval**.

## Evidence status

- Sanitized logs: none yet — no infrastructure exists.
- Model health: Windows-verified only; ARM64 inference UNVERIFIED.
- HTTPS: not configured (no domain/instance yet).
- Rollback: N/A — nothing deployed. When deployed, rollback =
  `docker compose down` + `git checkout <prev>` + mongodump restore.

## Next action

**User must choose:** (a) install/configure OCI CLI and provide compartment
OCID so I can execute Steps 1–4, or (b) run the runbook manually and share
command outputs for my verification. I remain stopped at this blocker until
then.
