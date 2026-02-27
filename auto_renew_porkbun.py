#!/usr/bin/env python3
"""
Fetch and install Porkbun SSL certificates for configured domains.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

DEFAULT_CERT_BASE = Path("/etc/ssl/certs")
DEFAULT_KEY_BASE = Path("/etc/ssl/private")
DEFAULT_API_BASE = "https://api.porkbun.com/api/json/v3"


@dataclass
class Config:
    api_key_env: str
    secret_api_key_env: str
    env_file: Path | None
    domains: list[str]
    non_nginx_hook: list[str] | None
    domain_hooks: dict[str, list[str]]
    nginx_enabled: bool
    nginx_action: str
    cert_base_dir: Path
    key_base_dir: Path
    cert_filename: str
    key_filename: str
    public_key_filename: str
    api_base_url: str


def _as_cmd(value: Any, field_name: str) -> list[str]:
    if isinstance(value, str):
        cmd = shlex.split(value)
    elif isinstance(value, list) and all(isinstance(i, str) for i in value):
        cmd = value
    else:
        raise ValueError(f"'{field_name}' must be a string or list of strings")
    if not cmd:
        raise ValueError(f"'{field_name}' cannot be empty")
    return cmd


def _normalize_pem(text: str) -> str:
    # Preserve exact PEM body, but enforce trailing newline for stable compares/writes.
    return text.rstrip() + "\n"


def load_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        raise ValueError(f".env file not found: {path}")
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        if key:
            values[key] = value
    return values


def load_config(path: Path) -> Config:
    with path.open("r", encoding="utf-8") as f:
        raw = json.load(f)

    domains = raw.get("domains")
    if not isinstance(domains, list) or not domains or not all(isinstance(d, str) and d.strip() for d in domains):
        raise ValueError("'domains' must be a non-empty list of domain strings")
    domains = [d.strip().lower() for d in domains]

    non_nginx_hook = raw.get("non_nginx_hook")
    parsed_non_nginx_hook = _as_cmd(non_nginx_hook, "non_nginx_hook") if non_nginx_hook else None

    raw_domain_hooks = raw.get("domain_hooks", {})
    if not isinstance(raw_domain_hooks, dict):
        raise ValueError("'domain_hooks' must be a map of domain -> command")
    domain_hooks: dict[str, list[str]] = {}
    for domain, command in raw_domain_hooks.items():
        if not isinstance(domain, str) or not domain.strip():
            raise ValueError("'domain_hooks' contains an invalid domain key")
        domain_hooks[domain.strip().lower()] = _as_cmd(command, f"domain_hooks['{domain}']")

    nginx_enabled = bool(raw.get("nginx_enabled", True))
    nginx_action = str(raw.get("nginx_action", "reload")).lower().strip()
    if nginx_action not in {"reload", "restart"}:
        raise ValueError("'nginx_action' must be 'reload' or 'restart'")

    cert_base_dir = Path(str(raw.get("cert_base_dir", str(DEFAULT_CERT_BASE))))
    key_base_dir = Path(str(raw.get("key_base_dir", str(DEFAULT_KEY_BASE))))
    env_file_raw = raw.get("env_file")
    env_file = Path(str(env_file_raw)).expanduser() if env_file_raw else None

    return Config(
        api_key_env=str(raw.get("api_key_env", "PORKBUN_API_KEY")),
        secret_api_key_env=str(raw.get("secret_api_key_env", "PORKBUN_SECRET_API_KEY")),
        env_file=env_file,
        domains=domains,
        non_nginx_hook=parsed_non_nginx_hook,
        domain_hooks=domain_hooks,
        nginx_enabled=nginx_enabled,
        nginx_action=nginx_action,
        cert_base_dir=cert_base_dir,
        key_base_dir=key_base_dir,
        cert_filename=str(raw.get("cert_filename", "fullchain.pem")),
        key_filename=str(raw.get("key_filename", "privkey.pem")),
        public_key_filename=str(raw.get("public_key_filename", "pubkey.pem")),
        api_base_url=str(raw.get("api_base_url", DEFAULT_API_BASE)).rstrip("/"),
    )


class PorkbunClient:
    def __init__(self, api_base_url: str, api_key: str, secret_api_key: str, timeout_seconds: int = 20):
        self.api_base_url = api_base_url
        self.api_key = api_key
        self.secret_api_key = secret_api_key
        self.timeout_seconds = timeout_seconds

    def _post(self, endpoint: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {
            "apikey": self.api_key,
            "secretapikey": self.secret_api_key,
        }
        if payload:
            body.update(payload)

        req = Request(
            url=f"{self.api_base_url}/{endpoint.lstrip('/')}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
        except HTTPError as exc:
            raise RuntimeError(f"Porkbun HTTP error {exc.code} on '{endpoint}'") from exc
        except URLError as exc:
            raise RuntimeError(f"Porkbun network error on '{endpoint}': {exc.reason}") from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Porkbun returned invalid JSON for '{endpoint}'") from exc

        status = str(parsed.get("status", "")).upper()
        if status != "SUCCESS":
            message = parsed.get("message", "unknown error")
            raise RuntimeError(f"Porkbun API error on '{endpoint}': {message}")
        return parsed

    def list_all_domains(self) -> set[str]:
        domains: set[str] = set()
        start = 0
        while True:
            response = self._post("domain/listAll", {"start": str(start)})
            chunk = response.get("domains", [])
            if not chunk:
                break
            for item in chunk:
                if isinstance(item, dict) and isinstance(item.get("domain"), str):
                    domains.add(item["domain"].lower())
            start += 1000
        return domains

    def retrieve_ssl_bundle(self, managed_domain: str) -> dict[str, str]:
        response = self._post(f"ssl/retrieve/{managed_domain}")
        cert = response.get("certificatechain")
        priv = response.get("privatekey")
        pub = response.get("publickey")
        if not all(isinstance(v, str) and v.strip() for v in [cert, priv, pub]):
            raise RuntimeError(f"Porkbun returned incomplete SSL bundle for '{managed_domain}'")
        return {
            "certificatechain": _normalize_pem(cert),
            "privatekey": _normalize_pem(priv),
            "publickey": _normalize_pem(pub),
        }


def run_cmd(cmd: list[str], label: str) -> None:
    print(f"[INFO] Running {label}: {' '.join(shlex.quote(p) for p in cmd)}")
    completed = subprocess.run(cmd, check=False)
    if completed.returncode != 0:
        raise RuntimeError(f"{label} failed with exit code {completed.returncode}")


def run_nginx(action: str) -> None:
    run_cmd(["nginx", "-t"], "nginx config test")
    if action == "reload":
        candidates = [
            ["systemctl", "reload", "nginx"],
            ["service", "nginx", "reload"],
            ["nginx", "-s", "reload"],
        ]
    else:
        candidates = [
            ["systemctl", "restart", "nginx"],
            ["service", "nginx", "restart"],
        ]
    errors: list[str] = []
    for cmd in candidates:
        try:
            run_cmd(cmd, f"nginx {action}")
            return
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{' '.join(cmd)} => {exc}")
    raise RuntimeError(f"Unable to {action} nginx:\n" + "\n".join(errors))


def atomic_write(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(path.parent), delete=False) as tmp:
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp_path = Path(tmp.name)
    os.chmod(tmp_path, mode)
    tmp_path.replace(path)


def read_text_if_exists(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None


def resolve_managed_domain(requested_domain: str, account_domains: set[str]) -> str | None:
    requested = requested_domain.lower()
    candidates = [d for d in account_domains if requested == d or requested.endswith("." + d)]
    if not candidates:
        return None
    return sorted(candidates, key=len, reverse=True)[0]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fetch/install Porkbun certs and restart dependent services")
    parser.add_argument("--config", default="./renew-config.json", help="Path to JSON config file")
    parser.add_argument("--domains", help="Optional comma-separated subset from config domains")
    parser.add_argument("--skip-hooks", action="store_true", help="Skip non-nginx and per-domain hooks")
    parser.add_argument("--dry-run", action="store_true", help="Do not write files or restart services")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config_path = Path(args.config).expanduser().resolve()
    if not config_path.exists():
        print(f"[ERROR] Config not found: {config_path}", file=sys.stderr)
        return 2

    try:
        config = load_config(config_path)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] Invalid config: {exc}", file=sys.stderr)
        return 2

    selected_domains = config.domains
    if args.domains:
        requested = [d.strip().lower() for d in args.domains.split(",") if d.strip()]
        unknown = sorted(set(requested) - set(config.domains))
        if unknown:
            print(f"[ERROR] Unknown domains (not in config): {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected_domains = requested

    if config.env_file:
        try:
            env_values = load_env_file(config.env_file)
            for key, value in env_values.items():
                os.environ.setdefault(key, value)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] Failed loading env file: {exc}", file=sys.stderr)
            return 2

    api_key = os.environ.get(config.api_key_env, "").strip()
    secret_api_key = os.environ.get(config.secret_api_key_env, "").strip()
    if not api_key or not secret_api_key:
        print(
            f"[ERROR] Missing API credentials. Set env vars '{config.api_key_env}' and '{config.secret_api_key_env}'.",
            file=sys.stderr,
        )
        return 2

    client = PorkbunClient(config.api_base_url, api_key, secret_api_key)

    try:
        account_domains = client.list_all_domains()
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] Could not list account domains: {exc}", file=sys.stderr)
        return 1

    if not account_domains:
        print("[ERROR] No domains found in Porkbun account.", file=sys.stderr)
        return 1

    requested_to_managed: dict[str, str] = {}
    unresolved: list[str] = []
    for domain in selected_domains:
        managed = resolve_managed_domain(domain, account_domains)
        if managed is None:
            unresolved.append(domain)
        else:
            requested_to_managed[domain] = managed

    if unresolved:
        print(
            "[ERROR] Domains not found in account or under owned zone: " + ", ".join(sorted(unresolved)),
            file=sys.stderr,
        )
        return 1

    print(f"[INFO] Selected domains: {', '.join(selected_domains)}")
    changed_domains: list[str] = []
    bundle_cache: dict[str, dict[str, str]] = {}

    for domain in selected_domains:
        managed = requested_to_managed[domain]
        if managed not in bundle_cache:
            try:
                print(f"[INFO] Fetching cert from Porkbun: requested={domain}, managed={managed}")
                bundle_cache[managed] = client.retrieve_ssl_bundle(managed)
            except Exception as exc:  # noqa: BLE001
                print(f"[ERROR] Failed retrieving cert for {managed}: {exc}", file=sys.stderr)
                return 1

        bundle = bundle_cache[managed]
        cert_file = config.cert_base_dir / domain / config.cert_filename
        pub_file = config.cert_base_dir / domain / config.public_key_filename
        key_file = config.key_base_dir / domain / config.key_filename

        current_cert = read_text_if_exists(cert_file)
        current_pub = read_text_if_exists(pub_file)
        current_key = read_text_if_exists(key_file)
        next_cert = bundle["certificatechain"]
        next_pub = bundle["publickey"]
        next_key = bundle["privatekey"]

        is_changed = current_cert != next_cert or current_pub != next_pub or current_key != next_key
        if not is_changed:
            print(f"[INFO] No cert change for {domain}")
            continue

        changed_domains.append(domain)
        print(f"[INFO] Certificate update needed for {domain}")
        if args.dry_run:
            continue

        atomic_write(cert_file, next_cert, 0o644)
        atomic_write(pub_file, next_pub, 0o644)
        atomic_write(key_file, next_key, 0o600)
        print(f"[INFO] Wrote cert files for {domain}")

    if not changed_domains:
        print("[INFO] No certificate changes detected. No restarts required.")
        return 0

    print(f"[INFO] Changed domains: {', '.join(changed_domains)}")
    if args.dry_run:
        print("[INFO] Dry run complete. Skipped service actions.")
        return 0

    if config.nginx_enabled:
        try:
            run_nginx(config.nginx_action)
            print(f"[INFO] nginx {config.nginx_action} completed.")
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] nginx handling failed: {exc}", file=sys.stderr)
            return 1
    else:
        print("[INFO] nginx handling is disabled by config.")

    if not args.skip_hooks:
        if config.non_nginx_hook:
            try:
                run_cmd(config.non_nginx_hook, "non-nginx hook")
            except Exception as exc:  # noqa: BLE001
                print(f"[ERROR] non-nginx hook failed: {exc}", file=sys.stderr)
                return 1
        for domain in changed_domains:
            if domain in config.domain_hooks:
                try:
                    run_cmd(config.domain_hooks[domain], f"domain hook ({domain})")
                except Exception as exc:  # noqa: BLE001
                    print(f"[ERROR] domain hook failed for {domain}: {exc}", file=sys.stderr)
                    return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
