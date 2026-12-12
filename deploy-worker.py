#!/usr/bin/env python3
"""Deploy the woni-share Worker + KV via the Cloudflare API.

Uses the stored custom.cf-workers credential (same mechanism as cf.py).
Steps: find account -> ensure KV namespace "woni-share" -> upload worker
script "woni-share-api" with SHARE binding -> report workers.dev URL.
"""
import json, sys, urllib.request, urllib.error, uuid

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

BASE = "https://api.cloudflare.com"
ALLOWED = ["api.cloudflare.com"]
HERE = "/home/hatch/workspace/woni-share"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused")


def call(method, path, body=None, raw=None, content_type=None):
    url = BASE + path
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, method=method)
    if data:
        req.add_header("Content-Type", content_type or "application/json")
    add_surrogate_to_request(req, "custom.cf-workers", allowed_hosts=ALLOWED)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(), NoRedirect())
        with opener.open(req, timeout=60) as resp:
            return read_json_response(resp)
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode()
        except Exception:
            pass
        raise SystemExit(f"HTTP {e.code} for {method} {path}: {detail}")


def main():
    accounts = call("GET", "/client/v4/accounts")
    if not accounts.get("success") or not accounts.get("result"):
        raise SystemExit(f"no account: {json.dumps(accounts)[:400]}")
    acct = accounts["result"][0]["id"]
    print("account:", acct)

    # KV namespace (reuse if it already exists)
    ns_id = None
    page = 1
    while not ns_id:
        listing = call("GET", f"/client/v4/accounts/{acct}/storage/kv/namespaces?per_page=100&page={page}")
        result = listing.get("result", [])
        for ns in result:
            if ns.get("title") == "woni-share":
                ns_id = ns["id"]
                break
        if len(result) < 100:
            break
        page += 1
    if not ns_id:
        created = call("POST", f"/client/v4/accounts/{acct}/storage/kv/namespaces", {"title": "woni-share"})
        ns_id = created["result"]["id"]
    print("kv namespace:", ns_id)

    # Upload worker script (multipart, ES module)
    with open(f"{HERE}/worker.js", "rb") as f:
        code = f.read()
    import os, secrets as _secrets
    key_path = os.path.join(HERE, "admin-key.env")
    if os.path.exists(key_path):
        raw_key = open(key_path).read().strip()
        if "=" not in raw_key or not raw_key.split("=", 1)[1]:
            raise SystemExit("admin-key.env 格式异常，已中止部署")
        admin_key = raw_key.split("=", 1)[1]
    else:
        admin_key = _secrets.token_hex(32)
        with open(key_path, "w") as f:
            f.write("ADMIN_KEY=" + admin_key + "\n")
        os.chmod(key_path, 0o600)
    base_metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2025-01-01",
        "bindings": [
            {"type": "kv_namespace", "name": "SHARE", "namespace_id": ns_id},
            {"type": "durable_object_namespace", "name": "ROOMS", "class_name": "RoomDO"},
            {"type": "durable_object_namespace", "name": "ROOMS2", "class_name": "RoomDO2"},
            {"type": "durable_object_namespace", "name": "ROOMS3", "class_name": "RoomDO3"},
            {"type": "durable_object_namespace", "name": "ROOMS4", "class_name": "RoomDO4"},
            {"type": "durable_object_namespace", "name": "ROOMS5", "class_name": "RoomDO5"},
            {"type": "durable_object_namespace", "name": "ROOMS6", "class_name": "RoomDO6"},
            {"type": "durable_object_namespace", "name": "ROOMS7", "class_name": "RoomDO7"},
            {"type": "durable_object_namespace", "name": "ROOMS8", "class_name": "RoomDO8"},
            {"type": "durable_object_namespace", "name": "ROOMS9", "class_name": "RoomDO9"},
            {"type": "secret_text", "name": "ADMIN_KEY", "text": admin_key},
        ],
    }

    def upload(metadata):
        boundary = "----woni" + uuid.uuid4().hex
        parts = []
        parts.append(f"--{boundary}\r\n".encode())
        parts.append(b'Content-Disposition: form-data; name="metadata"\r\nContent-Type: application/json\r\n\r\n')
        parts.append(json.dumps(metadata).encode() + b"\r\n")
        parts.append(f"--{boundary}\r\n".encode())
        parts.append(b'Content-Disposition: form-data; name="worker.js"; filename="worker.js"\r\nContent-Type: application/javascript+module\r\n\r\n')
        parts.append(code + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        raw = b"".join(parts)
        return call("PUT", f"/client/v4/accounts/{acct}/workers/scripts/woni-share-api",
                    raw=raw, content_type=f"multipart/form-data; boundary={boundary}")

    # First deploy of a class needs its SQLite migration; once the class
    # exists, sending it again is rejected, so fall back to a plain upload.
    CURRENT_DO_CLASS = "RoomDO9"  # keep in sync with worker.js exports
    try:
        up = upload({**base_metadata, "migrations": {"new_sqlite_classes": [CURRENT_DO_CLASS]}})
        print("worker uploaded (with DO migration):", up.get("success"))
    except SystemExit as e:
        # Only the "class already exists" case may fall back; auth or
        # syntax errors must surface, not be masked by a second upload.
        msg = str(e).lower()
        if "already" not in msg and "migration" not in msg and "class" not in msg:
            raise
        print("migration already applied, retrying without:", str(e)[:200])
        up = upload(base_metadata)
        print("worker uploaded (no migration):", up.get("success"))

    # Ensure the workers.dev route for this script is enabled
    # (a script uploaded via API returns error 1042 without it).
    try:
        en = call("POST", f"/client/v4/accounts/{acct}/workers/scripts/woni-share-api/subdomain",
                  {"enabled": True})
        print("script subdomain enabled:", en.get("success"))
    except SystemExit as e:
        print("subdomain enable failed (continuing):", str(e)[:200])

    # workers.dev subdomain
    sub = None
    try:
        got = call("GET", f"/client/v4/accounts/{acct}/workers/subdomain")
        sub = (got.get("result") or {}).get("subdomain")
    except SystemExit:
        sub = None
    if not sub:
        made = call("POST", f"/client/v4/accounts/{acct}/workers/subdomain", {"subdomain": "saberzhoun"})
        sub = made["result"]["subdomain"]
    print("workers.dev subdomain:", sub)
    print("API_BASE=https://woni-share-api." + sub + ".workers.dev")
    # Post-deploy self-check
    import time
    for attempt in range(6):
        try:
            req = urllib.request.Request(
                "https://woni-share-api." + sub + ".workers.dev/api/ping")
            with urllib.request.urlopen(req, timeout=15) as resp:
                print("ping check:", resp.status, resp.read()[:60])
            break
        except Exception as e:
            print("ping attempt", attempt + 1, "failed:", e)
            time.sleep(5)


if __name__ == "__main__":
    raise SystemExit(main())
