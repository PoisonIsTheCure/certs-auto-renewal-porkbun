# Porkbun Auto Renew Helper

This repo provides a script that:

- talks directly to the Porkbun API to retrieve SSL bundles,
- verifies selected domains belong to your Porkbun account,
- checks if certificate files actually changed for one or more domains,
- writes updated cert files only when changed,
- reloads/restarts `nginx` automatically when a cert changed,
- optionally runs your non-`nginx` restart hook for other services.

## Files

- `auto_renew_porkbun.py` - main script
- `renew-config.example.json` - sample config

## Requirements

- Python 3.8+
- Porkbun API key + secret key
- root permissions (recommended), because cert paths and service restarts usually require it

## Setup

1. Copy config:

   ```bash
   cp renew-config.example.json renew-config.json
   ```

2. Edit `renew-config.json`:
   - set `api_key_env` / `secret_api_key_env` (or keep defaults)
   - set `env_file` if you want to load creds from `.env`
   - list all domains you host in `domains`
   - keep `nginx_enabled: true` so nginx is handled automatically
   - set `non_nginx_hook` only for non-nginx services

3. Create `.env` (if using `env_file`):

   ```bash
   cat > .env <<'EOF'
   PORKBUN_API_KEY=your_api_key_here
   PORKBUN_SECRET_API_KEY=your_secret_api_key_here
   EOF
   chmod 600 .env
   ```

4. Make script executable:

   ```bash
   chmod +x auto_renew_porkbun.py
   ```

## Run manually

```bash
sudo ./auto_renew_porkbun.py --config ./renew-config.json
```

Optional subset of domains:

```bash
sudo ./auto_renew_porkbun.py --config ./renew-config.json --domains example.com,api.example.com
```

Skip non-nginx hooks:

```bash
sudo ./auto_renew_porkbun.py --config ./renew-config.json --skip-hooks
```

Dry run (fetch + compare, no writes/restarts):

```bash
sudo ./auto_renew_porkbun.py --config ./renew-config.json --dry-run
```

## Suggested cron job

Run every day at 03:20:

```cron
20 3 * * * /usr/bin/python3 /path/to/auto_renew_porkbun.py --config /path/to/renew-config.json >> /var/log/porkbun-renew.log 2>&1
```

## Notes

- Certificates are tracked under:
  - `/etc/ssl/certs/<domain>`
  - `/etc/ssl/private/<domain>`
- Written filenames per domain folder (configurable):
  - cert chain: `fullchain.pem`
  - private key: `privkey.pem`
  - public key: `pubkey.pem`
- `nginx` is only reloaded/restarted if certificate contents changed.
- Your non-nginx hook is only called when certs changed.
