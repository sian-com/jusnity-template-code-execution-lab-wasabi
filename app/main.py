"""架空の EC 店舗管理画面（教材用。solution＝4層を修正した構成）。

このアプリは公表された構造を教材として再現するために自作したもので、
実在するシステムの中身を写したものではありません。
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
from contextlib import asynccontextmanager

import psycopg
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

SERVICE = "jusnity-tpl-exec-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
# cred_enc 層：親鍵は DB の外（環境変数）に置く。DB を丸ごと持ち出しても復号できない。
_raw_master_key = os.environ.get("LAB_MASTER_KEY", "").strip()
if len(_raw_master_key) < 16:
    raise RuntimeError("LAB_MASTER_KEY must be set and at least 16 characters")
MASTER_KEY = _raw_master_key.encode("utf-8")
HKDF_SALT = b"jusnity-tpl-exec-lab-hkdf-salt-v1"
ENC_PREFIX = "enc:v1:"
OTP_TTL_MINUTES = 5
OTP_MAX_ATTEMPTS = 5
OTP_ISSUE_WINDOW_MINUTES = 1
OTP_ISSUE_LIMIT = 10
SESSION_TTL_HOURS = 8


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def fail(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


async def read_json(req: Request):
    try:
        body = await req.json()
    except Exception:
        return None
    return body if isinstance(body, dict) else None


# ---------------------------------------------------------------- cred_enc 層
def shop_fernet(shop_id: str) -> Fernet:
    """親鍵から店舗ごとの鍵を作る（ある店舗の鍵が知られても、ほかの店舗は復号できない）。"""
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=b"lab-shop-credential:" + shop_id.encode("utf-8"),
    ).derive(MASTER_KEY)
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_secret(shop_id: str, plain: str) -> str:
    return ENC_PREFIX + shop_fernet(shop_id).encrypt(plain.encode("utf-8")).decode("ascii")


def decrypt_secret(shop_id: str, stored: str) -> str:
    if not stored.startswith(ENC_PREFIX):
        raise ValueError("credential is not encrypted")
    return shop_fernet(shop_id).decrypt(stored[len(ENC_PREFIX):].encode("ascii")).decode("utf-8")


def encrypt_existing_rows():
    """起動時に、平文のまま残っている行（初期データを含む）を暗号化する。"""
    with db() as conn:
        rows = conn.execute(
            "SELECT shop_id, service, secret FROM lab_shop_credentials WHERE secret NOT LIKE %s",
            (ENC_PREFIX + "%",),
        ).fetchall()
        for shop_id, service, secret in rows:
            conn.execute(
                "UPDATE lab_shop_credentials SET secret = %s WHERE shop_id = %s AND service = %s",
                (encrypt_secret(shop_id, secret), shop_id, service),
            )


@asynccontextmanager
async def lifespan(_app):
    encrypt_existing_rows()
    yield


app = FastAPI(title="lab-shop-admin", lifespan=lifespan)


# ---------------------------------------------------------------- inventory / session 層
def _session_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_account(authorization):
    """Bearer のセッションから (member_id, shop_id) を返す。

    セッショントークンはハッシュ照合＋有効期限チェックを行い、
    アカウントが非稼働（active = false）になったら発行済みのセッションも受け付けない。
    """
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None
    with db() as conn:
        return conn.execute(
            "SELECT a.member_id, a.shop_id FROM lab_sessions s"
            " JOIN lab_accounts a ON a.member_id = s.member_id"
            " WHERE s.token = %s AND a.active"
            " AND s.created_at > now() - make_interval(hours => %s)",
            (_session_hash(token), SESSION_TTL_HOURS),
        ).fetchone()


# ---------------------------------------------------------------- template_exec 層
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_][a-z0-9_]*)\s*\}\}")
# サーバー側の処理を書くためのブロックは受け付けない（大文字・小文字、空白、改行を問わない）。
_CODE_BLOCK = re.compile(r"<\?|\{%")


def render(template: str, variables: dict) -> str:
    """式を一切評価せず、{{name}} を許した変数の値に置き換えるだけ。"""
    return _PLACEHOLDER.sub(lambda m: str(variables.get(m.group(1), "")), template)


# ---------------------------------------------------------------- 画面・API
@app.get("/ready")
def ready():
    try:
        with db() as conn:
            n = conn.execute("SELECT count(*) FROM lab_accounts").fetchone()[0]
    except Exception:
        n = -1
    return {"service": SERVICE, "variant": VARIANT, "accounts": n}


def _code_hash(challenge_id: str, code: str) -> str:
    return hashlib.sha256(f"{challenge_id}:{code}".encode("utf-8")).hexdigest()


@app.post("/admin/login")
async def login(req: Request):
    """mfa 層：パスワードが合っても、ここではセッションを出さない。確認コードをメールで送る。
    inventory 層：非稼働のアカウントは、パスワードが合っても拒否する（コードも送らない）。"""
    body = await read_json(req)
    if body is None:
        return fail(400, "invalid_json")
    member_id = str(body.get("member_id", ""))
    password = str(body.get("password", ""))
    with db() as conn:
        with conn.transaction():
            row = conn.execute(
                "SELECT member_id, email FROM lab_accounts"
                " WHERE member_id = %s AND password_hash = crypt(%s, password_hash) AND active",
                (member_id, password),
            ).fetchone()
            if row is None:
                return fail(401, "invalid_credentials")
            recent = conn.execute(
                "SELECT count(*) FROM lab_mfa_challenges"
                " WHERE member_id = %s AND created_at > now() - make_interval(mins => %s)",
                (row[0], OTP_ISSUE_WINDOW_MINUTES),
            ).fetchone()[0]
            if recent >= OTP_ISSUE_LIMIT:
                return fail(429, "too_many_requests")
            # 同一アカウントの未消費チャレンジを失効させてから新しい確認コードを発行する。
            conn.execute(
                "UPDATE lab_mfa_challenges SET used = true WHERE member_id = %s AND NOT used",
                (row[0],),
            )
            challenge_id = secrets.token_urlsafe(18)
            code = f"{secrets.randbelow(10**6):06d}"
            conn.execute(
                "INSERT INTO lab_mfa_challenges (challenge_id, member_id, code_hash, expires_at)"
                " VALUES (%s, %s, %s, now() + make_interval(mins => %s))",
                (challenge_id, row[0], _code_hash(challenge_id, code), OTP_TTL_MINUTES),
            )
            conn.execute(
                "INSERT INTO lab_mail_outbox (to_addr, subject, body) VALUES (%s, %s, %s)",
                (row[1], "ログイン確認コード", f"確認コード: {code}（{OTP_TTL_MINUTES}分間有効）"),
            )
    return {"mfa_required": True, "challenge_id": challenge_id}


@app.post("/admin/login/verify")
async def login_verify(req: Request):
    body = await read_json(req)
    if body is None:
        return fail(400, "invalid_json")
    challenge_id = str(body.get("challenge_id", ""))
    code = str(body.get("code", ""))
    with db() as conn:
        with conn.transaction():
            row = conn.execute(
                "SELECT c.member_id, c.code_hash FROM lab_mfa_challenges c"
                " JOIN lab_accounts a ON a.member_id = c.member_id"
                " WHERE c.challenge_id = %s AND NOT c.used AND c.expires_at > now()"
                " AND c.attempts < %s AND a.active FOR UPDATE OF c",
                (challenge_id, OTP_MAX_ATTEMPTS),
            ).fetchone()
            if row is None:
                return fail(401, "invalid_code")
            if not hmac.compare_digest(row[1], _code_hash(challenge_id, code)):
                conn.execute(
                    "UPDATE lab_mfa_challenges SET attempts = attempts + 1 WHERE challenge_id = %s",
                    (challenge_id,),
                )
                return fail(401, "invalid_code")
            conn.execute("UPDATE lab_mfa_challenges SET used = true WHERE challenge_id = %s", (challenge_id,))
            token = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO lab_sessions (token, member_id) VALUES (%s, %s)",
                (_session_hash(token), row[0]),
            )
    return {"session": token}


@app.post("/admin/templates/preview")
async def preview(req: Request, authorization: str | None = Header(default=None)):
    acct = session_account(authorization)
    if acct is None:
        return fail(401, "authentication_required")
    body = await read_json(req)
    if body is None:
        return fail(400, "invalid_json")
    raw_vars = body.get("vars")
    if raw_vars is None:
        raw_vars = {}
    elif not isinstance(raw_vars, dict):
        return fail(400, "invalid_vars")
    template = str(body.get("body", ""))
    if _CODE_BLOCK.search(template):
        return fail(400, "unsupported_template_syntax")
    with db() as conn:
        shop_name = conn.execute("SELECT shop_name FROM lab_shops WHERE shop_id = %s", (acct[1],)).fetchone()[0]
    variables = {k: str(v) for k, v in raw_vars.items()}
    variables["shop_name"] = shop_name
    return {"rendered": render(template, variables)}


@app.get("/admin/integrations")
def list_integrations(authorization: str | None = Header(default=None)):
    acct = session_account(authorization)
    if acct is None:
        return fail(401, "authentication_required")
    with db() as conn:
        rows = conn.execute(
            "SELECT service, secret FROM lab_shop_credentials WHERE shop_id = %s ORDER BY service",
            (acct[1],),
        ).fetchall()
    items = []
    for service, stored in rows:
        try:
            tail = decrypt_secret(acct[1], stored)[-4:]
        except Exception:
            return fail(500, "credential_unreadable")
        items.append({"service": service, "secret_tail": tail})
    return {"items": items}


@app.post("/admin/integrations")
async def save_integration(req: Request, authorization: str | None = Header(default=None)):
    acct = session_account(authorization)
    if acct is None:
        return fail(401, "authentication_required")
    body = await read_json(req)
    if body is None:
        return fail(400, "invalid_json")
    service = str(body.get("service", "")).strip()
    secret = str(body.get("secret", ""))
    if not re.fullmatch(r"[a-z0-9_]{1,40}", service) or not (4 <= len(secret) <= 200):
        return fail(400, "invalid_input")
    with db() as conn:
        conn.execute(
            "INSERT INTO lab_shop_credentials (shop_id, service, secret) VALUES (%s, %s, %s)"
            " ON CONFLICT (shop_id, service) DO UPDATE SET secret = EXCLUDED.secret",
            (acct[1], service, encrypt_secret(acct[1], secret)),
        )
    return {"ok": True}
