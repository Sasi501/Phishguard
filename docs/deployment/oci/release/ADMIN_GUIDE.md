# PhishGuard AI — Administrator Guide

## Stack layout (single VM, docker compose)

`phishguard/deploy/oci/docker-compose.yml`: `mongo` (auth, internal only),
`backend` (FastAPI+ML, read-only rootfs, non-root), `frontend` (nginx SPA +
`/api` proxy), `caddy` (TLS edge, `--profile tls`).

## Secrets & configuration

All secrets live in `deploy/oci/.env` (git-ignored, mode 600):
`APP_SECRET_KEY`, `ADMIN_API_KEY`, `MONGO_ROOT_USER/PASSWORD`, `DOMAIN`,
optional `GEMINI_API_KEY(S)`, `REDIS_URL`.
Production-required env: `TRUSTED_HOSTS=<domain>`,
`CORS_ORIGINS=https://<domain>`, `SCAN_MAX_CONCURRENT=4`,
`SCREENSHOT_ENABLED=0`, `PHASE2_PERSISTENCE_MODE=auto|strict`.

Rotate: change value in `.env` → `docker compose up -d backend`.
`APP_SECRET_KEY` rotation invalidates all analyst tokens (expected).

## Routine operations

```bash
cd phishguard/deploy/oci
docker compose ps                    # health
docker compose logs -f backend       # app logs (sanitized)
docker compose restart backend       # graceful (90 s drain)
docker stats                         # CPU/RAM vs limits
df -h /                              # disk
docker compose exec mongo mongosh -u $MONGO_ROOT_USER -p \
  --authenticationDatabase admin phishguard   # DB shell
```

## Backup

```bash
# Mongo dump (run nightly via cron on the VM):
docker compose exec -T mongo mongodump --archive --gzip \
  -u "$MONGO_ROOT_USER" -p "$MONGO_ROOT_PASSWORD" \
  --authenticationDatabase admin phishguard > /backups/pg-$(date +%F).archive.gz
# Optional off-box copy: OCI Object Storage (Always Free 20 GB) via
# `oci os object put` or rclone.
```

Registry models persist in the `registry-data` volume; promoted versions
survive redeploys. HF cache (`hf-cache` volume) holds the ~2.2 GB multilingual
model — back up only if you want to avoid a re-download.

## Restore / rollback

- **App rollback**: `git checkout <prev-tag>` in repo →
  `docker compose up -d --build`. Images are tagged (`phishguard-*:oci03`);
  keep prior tags.
- **DB restore**: `docker compose down` →
  `docker compose exec -T mongo mongorestore --archive --gzip
  --authenticationDatabase admin < backup.archive.gz`.
- **Full rebuild**: `docker compose down -v` destroys ALL volumes — only for
  disaster recovery; restore from mongodump + re-pull model registry.

## Monitoring hooks

- `GET /api/health/` — engines + persistence state (use for uptime checks).
- `GET /api/stats/` — public counters.
- `X-PhishGuard-Persistence` response header — `mongodb` vs degraded `memory`.
- Admin audit: `GET /api/audit/admin/all/` (X-ADMIN-KEY).
- Rate limits: `RATE_LIMIT_WINDOW/REQUESTS` env; `SCAN_MAX_CONCURRENT`
  bounds heavy-scan parallelism (raise only with RAM evidence).

## Security posture reminders

- Only Caddy 80/443 (or loopback 8080 in dev) is published; backend/mongo
  have no host ports — verify with `docker compose port` and OCI NSG.
- OS firewall (ufw) should mirror: allow OpenSSH (+80/443 if TLS).
- `SCREENSHOT_ENABLED=0` unless the SSRF-guarded pipeline is reviewed;
  Selenium/Chrome path is unavailable on arm64 anyway.
- Never set `MONGODB_TLS_ALLOW_INVALID_CERTIFICATES=true` in prod.
