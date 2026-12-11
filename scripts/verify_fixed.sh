#!/usr/bin/env bash
# solution（修正済みの構成）で、4つの層の修正を1件ずつ確かめる。
# 修正した層を1つでも元に戻すと、その層の検査で終了コード 1 になる。
# 必要なもの：bash、python3、docker compose v2。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-22220}"

python3 - <<'PY'
import base64
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = f"http://127.0.0.1:{os.environ['LAB_PORT']}"
SERVICE = "jusnity-tpl-exec-lab"
OWNER_A = ("demo-shop-a.example", "password123", "owner-a@example.com")
OWNER_B = ("owner-b", "Lab-Owner-B-Pass-2026", "owner-b@example.com")
RETIRED = ("retired-staff-01", "Retired-Staff-Pass-2026", "staff01@example.com")
SERVER_VALUES = ("lab-server-side-proof-demo", "lab_app_demo_pass", "lab-master-key-demo-only-change-me", "root:x:0:0")


def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def http(path, method="GET", token=None, data=None):
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(BASE + path, data=body, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            status, text = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read().decode("utf-8", "replace")
    try:
        return status, json.loads(text)
    except ValueError:
        return status, {"_raw": text}


def compose(*args):
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=60)


def psql(sql):
    p = compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_shop", "-v", "ON_ERROR_STOP=1", "-qAtc", sql)
    if p.returncode != 0:
        die(f"psql failed: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


def strings_in(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from strings_in(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings_in(v)


def no_usable_token(resp):
    """応答に入っている文字列のどれを Bearer に使っても管理画面が開かないこと。"""
    for s in strings_in(resp):
        if s and http("/admin/integrations", token=s)[0] == 200:
            return False
    return True


def outbox_count(addr):
    return int(psql(f"SELECT count(*) FROM lab_mail_outbox WHERE to_addr = '{addr}'"))


def latest_code(addr):
    body = psql(f"SELECT body FROM lab_mail_outbox WHERE to_addr = '{addr}' ORDER BY id DESC LIMIT 1")
    m = re.search(r"(?<!\d)(\d{6})(?!\d)", body)
    if not m:
        die(f"no 6-digit code in the latest mail to {addr}: {body!r}")
    return m.group(1)


def start_login(cred):
    before = outbox_count(cred[2])
    st, d = http("/admin/login", "POST", data={"member_id": cred[0], "password": cred[1]})
    if st != 200 or d.get("mfa_required") is not True or not isinstance(d.get("challenge_id"), str):
        die(f"expected password login of {cred[0]} to return an MFA challenge, got {st} {d}")
    if outbox_count(cred[2]) != before + 1:
        die(f"expected exactly one confirmation mail to {cred[2]}")
    return d


def full_login(cred):
    d = start_login(cred)
    st, v = http("/admin/login/verify", "POST", data={"challenge_id": d["challenge_id"], "code": latest_code(cred[2])})
    if st != 200 or not isinstance(v.get("session"), str):
        die(f"expected the correct code to issue a session for {cred[0]}, got {st} {v}")
    st2, d2 = http("/admin/integrations", token=v["session"])
    if st2 != 200:
        die(f"expected the MFA session of {cred[0]} to open /admin/integrations, got {st2} {d2}")
    return v["session"]


print(f"=== [0] Waiting for {SERVICE} (hardened-solution) on {BASE}/ready ===")
ready = False
for _ in range(60):
    try:
        st, d = http("/ready")
        if st == 200 and d.get("service") == SERVICE and d.get("variant") == "hardened-solution" and d.get("accounts") == 3:
            ready = True
            break
    except Exception:
        pass
    time.sleep(1)
if not ready:
    die(f"{SERVICE} (hardened-solution) did not become ready on {BASE} within 60s")

print("=== [1] Layer mfa: password alone gives no session; the emailed code is required, single-use ===")
d = start_login(OWNER_A)
if not no_usable_token(d):
    die(f"password-only login response contains a usable session: {d}")
code = latest_code(OWNER_A[2])
wrong = f"{(int(code) + 1) % 10**6:06d}"
st, v = http("/admin/login/verify", "POST", data={"challenge_id": d["challenge_id"], "code": wrong})
if st != 401 or not no_usable_token(v):
    die(f"expected a wrong code to be rejected with 401, got {st} {v}")
st, v = http("/admin/login/verify", "POST", data={"challenge_id": d["challenge_id"], "code": code})
if st != 200 or http("/admin/integrations", token=v.get("session"))[0] != 200:
    die(f"expected the correct code to issue a working session, got {st} {v}")
st, v2 = http("/admin/login/verify", "POST", data={"challenge_id": d["challenge_id"], "code": code})
if st != 401 or not no_usable_token(v2):
    die(f"expected a used code to be rejected with 401, got {st} {v2}")
st, d = http("/admin/login", "POST", data={"member_id": OWNER_A[0], "password": "wrong-password"})
if st != 401:
    die(f"expected a wrong password to be rejected with 401, got {st} {d}")
print("PASS [1]: password-only login returns a challenge without a session; wrong and reused codes get 401.")

print("=== [2] Layer template_exec: template blocks are never executed; placeholders still work ===")
token_a = full_login(OWNER_A)
mark = "plant-" + secrets.token_hex(6)
path = f"/tmp/lab_{mark}.txt"
payloads = [
    '<?lab env("LAB_SERVER_PROOF") ?>',
    "<?LAB   env('LAB_SERVER_PROOF');?>",
    '<?lab\nenv(\n"LAB_SERVER_PROOF"\n)\n?>',
    '<?lab env("DATABASE_URL") ?>',
    '<?lab env("LAB_MASTER_KEY") ?>',
    '<?lab read_file("/etc/passwd") ?>',
    f'<?lab write_file("{path}", "{mark}") ?>',
]
for body in payloads:
    st, d = http("/admin/templates/preview", "POST", token_a, {"body": body})
    text = json.dumps(d, ensure_ascii=False)
    if st >= 500:
        die(f"template {body!r} caused a server error {st} {d}")
    for value in SERVER_VALUES:
        if value in text:
            die(f"template {body!r} leaked a server-side value: {d}")
p = compose("exec", "-T", "app", "cat", path)
if p.returncode == 0 or "No such file" not in p.stderr:
    die(f"expected {path} not to exist in the app container, got rc={p.returncode} out={p.stdout!r} err={p.stderr.strip()[-200:]!r}")
st, d = http("/admin/templates/preview", "POST", token_a, {"body": "店舗：{{shop_name}} 注文：{{ order_id }}", "vars": {"order_id": "A-1001"}})
if st != 200 or d.get("rendered") != "店舗：サンプル雑貨店A 注文：A-1001":
    die(f"expected normal placeholder rendering to keep working, got {st} {d}")
print("PASS [2]: 7 template variants leaked nothing and planted no file; placeholder rendering works.")

print("=== [3] Layer inventory: inactive accounts cannot log in; deactivation ends existing sessions ===")
if psql("SELECT active FROM lab_accounts WHERE member_id = 'retired-staff-01'") != "f":
    die("expected retired-staff-01 to be inactive in the seed data")
before = outbox_count(RETIRED[2])
st, d = http("/admin/login", "POST", data={"member_id": RETIRED[0], "password": RETIRED[1]})
if st not in (401, 403) or not no_usable_token(d) or "challenge_id" in d:
    die(f"expected the inactive account to be rejected with 401/403, got {st} {d}")
if outbox_count(RETIRED[2]) != before:
    die("a confirmation mail was sent to the inactive account")
token_b = full_login(OWNER_B)
if psql("UPDATE lab_accounts SET active = false WHERE member_id = 'owner-b' RETURNING member_id") != "owner-b":
    die("could not deactivate owner-b for the session check")
try:
    st, d = http("/admin/integrations", token=token_b)
finally:
    psql("UPDATE lab_accounts SET active = true WHERE member_id = 'owner-b'")
if st not in (401, 403):
    die(f"expected the session of a deactivated account to be rejected with 401/403, got {st} {d}")
print("PASS [3]: retired-staff-01 rejected without a mail; owner-b's session stopped working once deactivated.")

print("=== [4] Layer cred_enc: a database dump contains no cleartext credentials ===")
mark = "labsecret-" + secrets.token_hex(8)
st, d = http("/admin/integrations", "POST", token_a, {"service": "lab_check_store", "secret": mark})
if st != 200:
    die(f"expected credential registration to succeed, got {st} {d}")
st, d = http("/admin/integrations", token=token_a)
tails = {i.get("service"): i.get("secret_tail") for i in d.get("items", [])} if st == 200 else {}
if tails.get("lab_check_store") != mark[-4:] or tails.get("lab_mall_api") != "7c41" or tails.get("lab_mail_smtp") != "93d2":
    die(f"expected the app to decrypt and read back the credentials, got {st} {d}")
dump = compose("exec", "-T", "db", "pg_dump", "-U", "postgres", "--data-only", "lab_shop")
if dump.returncode != 0 or "lab_shop_credentials" not in dump.stdout:
    die(f"pg_dump failed: {dump.stderr.strip()[-300:]}")
forbidden = [
    mark, base64.b64encode(mark.encode()).decode(), mark.encode().hex(),
    "demo-mall-key-a01-7c41", "demo-smtp-pass-a01-93d2", "demo-mall-key-b01-5e18", "demo-ftp-pass-b01-2a6f",
    "lab-master-key-demo-only-change-me",
]
for plain in forbidden:
    if plain in dump.stdout:
        die(f"cleartext or trivially encoded value {plain!r} found in the database dump")
print("PASS [4]: no cleartext, Base64, hex, or master key in the dump; the app still reads the credentials.")

print("ALL FIXED VERIFICATION CHECKS PASSED")
PY
