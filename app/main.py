"""架空の EC 店舗管理画面（教材用。main＝脆弱性のある構成）。

このアプリは公表された構造を教材として再現するために自作したもので、
実在するシステムの中身を写したものではありません。
"""
import ast
import os
import re
import secrets

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

SERVICE = "jusnity-tpl-exec-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="lab-shop-admin")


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


def session_account(authorization):
    """Bearer のセッションから (member_id, shop_id) を返す。

    脆弱性（inventory 層）：アカウントが非稼働（active = false）になっても、
    発行済みのセッションをそのまま受け付ける。
    """
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    with db() as conn:
        return conn.execute(
            "SELECT a.member_id, a.shop_id FROM lab_sessions s"
            " JOIN lab_accounts a ON a.member_id = s.member_id WHERE s.token = %s",
            (token,),
        ).fetchone()


# ---------------------------------------------------------------- テンプレート
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_][a-z0-9_]*)\s*\}\}")
# 脆弱性（template_exec 層）：テンプレートの中の <?lab 関数(引数) ?> を
# サーバー側の処理として実行する（PHP を書けるテンプレートに当たる教材用の仕組み）。
_SERVER_BLOCK = re.compile(r"<\?lab\s+([a-z_]+)\s*\((.*?)\)\s*;?\s*\?>", re.I | re.S)


def _fn_env(name):
    return os.environ.get(name, "")


def _fn_read_file(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read(4096)


def _fn_write_file(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return ""


SERVER_FUNCS = {"env": _fn_env, "read_file": _fn_read_file, "write_file": _fn_write_file}


def _run_server_block(m: re.Match) -> str:
    fn = SERVER_FUNCS.get(m.group(1).lower())
    if fn is None:
        return ""
    raw = m.group(2).strip()
    args = ast.literal_eval("(" + raw + ",)") if raw else ()
    return str(fn(*[str(a) for a in args]))


def render(template: str, variables: dict) -> str:
    out = _SERVER_BLOCK.sub(_run_server_block, template)
    return _PLACEHOLDER.sub(lambda m: str(variables.get(m.group(1), "")), out)


# ---------------------------------------------------------------- 画面・API
@app.get("/ready")
def ready():
    try:
        with db() as conn:
            n = conn.execute("SELECT count(*) FROM lab_accounts").fetchone()[0]
    except Exception:
        n = -1
    return {"service": SERVICE, "variant": VARIANT, "accounts": n}


@app.post("/admin/login")
async def login(req: Request):
    """脆弱性（mfa 層）：パスワードが合えば、それだけで管理画面のセッションを返す。
    脆弱性（inventory 層）：非稼働のアカウントでもログインできる。"""
    body = await read_json(req)
    if body is None:
        return fail(400, "invalid_json")
    member_id = str(body.get("member_id", ""))
    password = str(body.get("password", ""))
    with db() as conn:
        row = conn.execute(
            "SELECT member_id FROM lab_accounts"
            " WHERE member_id = %s AND password_hash = crypt(%s, password_hash)",
            (member_id, password),
        ).fetchone()
        if row is None:
            return fail(401, "invalid_credentials")
        token = secrets.token_urlsafe(24)
        conn.execute("INSERT INTO lab_sessions (token, member_id) VALUES (%s, %s)", (token, member_id))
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
    with db() as conn:
        shop_name = conn.execute("SELECT shop_name FROM lab_shops WHERE shop_id = %s", (acct[1],)).fetchone()[0]
    variables = {k: str(v) for k, v in raw_vars.items()}
    variables["shop_name"] = shop_name
    try:
        rendered = render(str(body.get("body", "")), variables)
    except Exception:
        return fail(400, "template_error")
    return {"rendered": rendered}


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
    return {"items": [{"service": s, "secret_tail": v[-4:]} for s, v in rows]}


@app.post("/admin/integrations")
async def save_integration(req: Request, authorization: str | None = Header(default=None)):
    """脆弱性（cred_enc 層）：外部サービスの認証情報を DB にそのまま（平文で）保管する。"""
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
            (acct[1], service, secret),
        )
    return {"ok": True}
