# PhishGuard OCI deployment — install & operate

Target: Oracle Cloud `VM.Standard.A1.Flex` (Ampere ARM64), Ubuntu 24.04 LTS.
Stack: Docker Compose — `backend` (FastAPI+ML), `mongo`, `frontend` (nginx),
optional `caddy` (TLS).

## 1. Provision (once)

```bash
# On the VM (ARM64):
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2
git clone <repo> phishguard && cd phishguard/phishguard/deploy/oci
```

Verify free-tier eligibility BEFORE creating resources (Always Free A1 can
return "Out of capacity" — retry or choose another AD).

## 2. Configure

```bash
cp .env.example .env
# fill: APP_SECRET_KEY, ADMIN_API_KEY, MONGO_ROOT_PASSWORD (openssl rand -hex 32)
# for public HTTPS also set DOMAIN=phishguard.yourdomain.com
```

Open only required ports in the OCI Security List / Network Security Group:
`80,443` (TLS mode) — nothing else. backend/mongo are internal-only.

## 3. Build & start

```bash
docker compose up -d --build            # loopback HTTP on 127.0.0.1:8080
docker compose --profile tls up -d --build   # public HTTPS via Caddy
```

First build on 2 OCPU takes a while (torch/transformers wheels ~3–4 GB
download). Subsequent builds use layer cache.

## 4. Verify

```bash
docker compose ps                          # all healthy
docker compose logs -f backend             # watch engine init
curl http://127.0.0.1:8080/api/health/     # engines ready, persistence=mongodb
curl https://$DOMAIN/api/health/           # TLS mode
```

Model integrity — verify repo artifacts against
`backend/MODEL_MANIFEST.json` (canonical copy inside the backend build
context; paths below are relative to `phishguard/`):

```bash
cd ../..   # repo's phishguard/ dir
python - <<'PY'
import hashlib, json
man = json.load(open('backend/MODEL_MANIFEST.json'))
bad = [m['path'] for m in man['models']
       if not m['path'].startswith('extension/')
       and hashlib.sha256(open(m['path'],'rb').read()).hexdigest() != m['sha256']]
print('MISMATCH:', bad) if bad else print('all backend models verified')
PY
```

## 5. Operate

```bash
docker compose restart backend       # graceful: stop_grace_period 90s
docker compose down                  # keeps volumes (data persists)
docker compose down -v               # DESTROYS mongo/registry/hf data — careful
docker compose logs -f mongo         # persistence logs
```

- Mongo data: `mongo-data` volume. Back up with
  `docker compose exec mongo mongodump --archive --gzip > backup.archive.gz`
  (run periodically; optionally ship to OCI Object Storage — free tier).
- Model registry promotions persist in `registry-data` volume.
- HF multilingual model cache persists in `hf-cache` volume (one ~2.2 GB
  download ever; set `HF_HUB_OFFLINE=1` in .env afterwards if desired).

## 6. Clients

- **Web**: `https://$DOMAIN` (TLS) or `http://127.0.0.1:8080` via SSH tunnel.
- **Chrome extension**: set backend URL in `chrome.storage.local`
  `pg_backend_url` = `https://$DOMAIN` (https enforced for remote hosts).
- **Android Aegis**: Settings → backend base URL = `https://$DOMAIN`
  (cleartext blocked in release builds).

## 7. Rollback

Images are tagged (`phishguard-backend:oci03`). Keep previous image tags;
`docker compose up -d` with an older compose/git rev restores prior state.
DB schema is forward-only — take a mongodump before upgrades.
