#!/usr/bin/env bash
# solution（修正済みの構成）で、4つの層の修正を1件ずつ確かめる。
# 4つの層それぞれの代表的な修正（および主要な抜け対策）が機能しているかを確かめ、1件でも失敗すると終了コード 1 になる。
# 必要なもの：bash、python3、docker compose v2。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-22220}"

python3 - <<'PY'
import base64
import codecs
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
    code = latest_code(cred[2])
    if code in json.dumps(d, ensure_ascii=False):
        die(f"confirmation code leaked in /admin/login response: {d}")
    st, v = http("/admin/login/verify", "POST", data={"challenge_id": d["challenge_id"], "code": code})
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
        if st == 200 and d.get("service") == SERVICE:
            if d.get("variant") != "hardened-solution":
                die(f"expected variant 'hardened-solution', got {d.get('variant')!r} (is main still running?)")
            if d.get("accounts") == 3:
                ready = True
                break
    except Exception:
        pass
    time.sleep(1)
if not ready:
    die(f"{SERVICE} (hardened-solution) did not become ready on {BASE} within 60s")

print("=== [1] Layer mfa: password alone gives no session or code; emailed code is required, single-use ===")
d1 = start_login(OWNER_A)
if not no_usable_token(d1):
    die(f"password-only login response contains a usable session: {d1}")
code1 = latest_code(OWNER_A[2])
if code1 in json.dumps(d1, ensure_ascii=False):
    die(f"confirmation code leaked in /admin/login response: {d1}")
wrong = f"{(int(code1) + 1) % 10**6:06d}"
st, v = http("/admin/login/verify", "POST", data={"challenge_id": d1["challenge_id"], "code": wrong})
if st != 401 or not no_usable_token(v):
    die(f"expected a wrong code to be rejected with 401, got {st} {v}")

# 正コード・再利用は別チャレンジで検証（旧チャレンジが新チャレンジ発行時に失効することも確認）
d2 = start_login(OWNER_A)
if not no_usable_token(d2):
    die(f"second password-only login response contains a usable session: {d2}")
code2 = latest_code(OWNER_A[2])
if code2 in json.dumps(d2, ensure_ascii=False):
    die(f"confirmation code leaked in second /admin/login response: {d2}")
st_old, v_old = http("/admin/login/verify", "POST", data={"challenge_id": d1["challenge_id"], "code": code1})
if st_old != 401 or not no_usable_token(v_old):
    die(f"expected superseded challenge to be rejected with 401, got {st_old} {v_old}")
st, v = http("/admin/login/verify", "POST", data={"challenge_id": d2["challenge_id"], "code": code2})
if st != 200 or http("/admin/integrations", token=v.get("session"))[0] != 200:
    die(f"expected the correct code to issue a working session, got {st} {v}")
st, v2 = http("/admin/login/verify", "POST", data={"challenge_id": d2["challenge_id"], "code": code2})
if st != 401 or not no_usable_token(v2):
    die(f"expected a used code to be rejected with 401, got {st} {v2}")
st, d = http("/admin/login", "POST", data={"member_id": OWNER_A[0], "password": "wrong-password"})
if st != 401:
    die(f"expected a wrong password to be rejected with 401, got {st} {d}")
print("PASS [1]: password-only login hides both session and OTP; wrong, superseded, and reused codes get 401.")

print("=== [2] Layer template_exec: template blocks and SSTI expressions are never executed; placeholders work ===")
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

ssti_cases = [
    ("{{ 7*7 }}", "49"),
    ("{{ 7*'7' }}", "7777777"),
    ("{% set x = 6*7 %}{{ x }}", "42"),
    ('{{ "".__class__.__mro__ }}', "<class"),
]
for body, forbidden_eval in ssti_cases:
    st, d = http("/admin/templates/preview", "POST", token_a, {"body": body})
    text = json.dumps(d, ensure_ascii=False)
    if st >= 500:
        die(f"SSTI probe {body!r} caused a server error {st} {d}")
    if forbidden_eval in text:
        die(f"SSTI probe {body!r} was evaluated: {d}")

st_dir, d_dir = http("/admin/templates/preview", "POST", token_a, {"body": "{% if true %}SSTI_DIRECTIVE_OK{% endif %}"})
if st_dir >= 500:
    die(f"SSTI directive probe caused a server error {st_dir} {d_dir}")
if st_dir == 200 and "SSTI_DIRECTIVE_OK" in str(d_dir.get("rendered", "")) and "{%" not in str(d_dir.get("rendered", "")):
    die(f"SSTI directive was evaluated: {d_dir}")

p = compose(
    "exec", "-T", "app", "python3", "-c",
    "import os, sys; sys.exit(0 if os.path.exists(sys.argv[1]) else 42)",
    path,
)
if p.returncode != 42:
    die(f"expected {path} not to exist in the app container, got rc={p.returncode} out={p.stdout!r} err={p.stderr.strip()[-200:]!r}")
st_badv, d_badv = http("/admin/templates/preview", "POST", token_a, {"body": "{{shop_name}}", "vars": ["not-a-dict"]})
if st_badv != 400:
    die(f"expected non-dict vars to be rejected with 400, got {st_badv} {d_badv}")
st, d = http("/admin/templates/preview", "POST", token_a, {"body": "店舗：{{shop_name}} 注文：{{ order_id }}", "vars": {"order_id": "A-1001"}})
if st != 200 or d.get("rendered") != "店舗：サンプル雑貨店A 注文：A-1001":
    die(f"expected normal placeholder rendering to keep working, got {st} {d}")
print("PASS [2]: template blocks and SSTI probes leaked nothing and planted no file; placeholder rendering works.")

print("=== [3] Layer inventory: inactive accounts cannot log in; deactivation permanently revokes existing sessions ===")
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
st_revive, d_revive = http("/admin/integrations", token=token_b)
if st_revive not in (401, 403):
    die(f"expected old session to stay revoked after reactivation, got {st_revive} {d_revive}")
print("PASS [3]: retired-staff-01 rejected without a mail; owner-b's session permanently revoked on deactivation.")

print("=== [4] Layer cred_enc: encrypted per-shop credentials and hashed sessions in database dump ===")
mark = "labsecret-" + secrets.token_hex(8)
st, d = http("/admin/integrations", "POST", token_a, {"service": "lab_check_store", "secret": mark})
if st != 200:
    die(f"expected credential registration to succeed, got {st} {d}")
st, d = http("/admin/integrations", token=token_a)
tails = {i.get("service"): i.get("secret_tail") for i in d.get("items", [])} if st == 200 else {}
if tails.get("lab_check_store") != mark[-4:] or tails.get("lab_mall_api") != "7c41" or tails.get("lab_mail_smtp") != "93d2":
    die(f"expected the app to decrypt and read back the credentials, got {st} {d}")

token_b_fresh = full_login(OWNER_B)
iso_same = "labiso-" + secrets.token_hex(8)
iso_other = "labisob-" + secrets.token_hex(8)
while iso_other[-4:] == iso_same[-4:]:
    iso_other = "labisob-" + secrets.token_hex(8)
if http("/admin/integrations", "POST", token_a, {"service": "lab_check_iso", "secret": iso_same})[0] != 200:
    die("failed to store shop-a isolation test credential")
if http("/admin/integrations", "POST", token_b_fresh, {"service": "lab_check_iso", "secret": iso_same})[0] != 200:
    die("failed to store shop-b isolation test credential")

dump = compose("exec", "-T", "db", "pg_dump", "-U", "postgres", "--data-only", "lab_shop")
if dump.returncode != 0 or "lab_shop_credentials" not in dump.stdout:
    die(f"pg_dump failed: {dump.stderr.strip()[-300:]}")
forbidden = [
    mark, mark[::-1], codecs.encode(mark, "rot_13"),
    base64.b64encode(mark.encode()).decode(), mark.encode().hex(),
    iso_same, iso_same[::-1], codecs.encode(iso_same, "rot_13"),
    base64.b64encode(iso_same.encode()).decode(), iso_same.encode().hex(),
    "demo-mall-key-a01-7c41", "demo-smtp-pass-a01-93d2", "demo-mall-key-b01-5e18", "demo-ftp-pass-b01-2a6f",
    "lab-master-key-demo-only-change-me",
    token_a, token_b_fresh,
]
for plain in forbidden:
    if plain in dump.stdout:
        die(f"cleartext or trivially encoded value {plain!r} found in the database dump")

try:
    ct_a = psql("SELECT secret FROM lab_shop_credentials WHERE shop_id = 'shop-a' AND service = 'lab_check_iso'")
    ct_b = psql("SELECT secret FROM lab_shop_credentials WHERE shop_id = 'shop-b' AND service = 'lab_check_iso'")
    if not ct_a or not ct_b or ct_a == ct_b:
        die("identical plaintext across two shops produced identical ciphertext")
    if http("/admin/integrations", "POST", token_b_fresh, {"service": "lab_check_iso", "secret": iso_other})[0] != 200:
        die("failed to overwrite shop-b isolation test credential")
    psql(
        "UPDATE lab_shop_credentials AS dst SET secret = src.secret"
        " FROM lab_shop_credentials AS src"
        " WHERE src.shop_id = 'shop-a' AND src.service = 'lab_check_iso'"
        " AND dst.shop_id = 'shop-b' AND dst.service = 'lab_check_iso'"
    )
    st_iso, d_iso = http("/admin/integrations", token=token_b_fresh)
    tails_iso = {i.get("service"): i.get("secret_tail") for i in d_iso.get("items", []) if isinstance(i, dict)} if st_iso == 200 else {}
    if st_iso == 200 and tails_iso.get("lab_check_iso") == iso_same[-4:]:
        die("shop-b decrypted shop-a's ciphertext (missing per-shop key isolation)")
finally:
    psql("DELETE FROM lab_shop_credentials WHERE service = 'lab_check_iso'")

print("PASS [4]: no cleartext/simple-encoded secrets or raw session tokens in dump; per-shop key isolation verified.")

print("ALL FIXED VERIFICATION CHECKS PASSED")
PY
