"""
教材用アカウント管理デモ（脆弱構成：main ブランチ）。

公表された構造上の要因（パスワード再設定機能に、既存のパスワードを知らない
第三者でもパスワードを変更できる脆弱性があった）を、ローカルで安全に再現する。
実在サービスの再現ではなく、教材用に創作した最小構成。
"""
import hashlib
import html
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import Body, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
# 教材用の固定ペッパー（実データ・実鍵ではない）
PWD_PEPPER = "lab_static_pepper_local_only"
RESET_TTL_MIN = 10

app = FastAPI(title="Account Console Demo Lab", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def hash_pw(password: str) -> str:
    return hashlib.sha256((PWD_PEPPER + password).encode("utf-8")).hexdigest()


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def json_default(obj):
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"not serializable: {type(obj)}")


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM portal_users")
        cnt = cur.fetchone()["cnt"]
    return {
        "status": "ok",
        "service": "jusnity-account-portal-lab",
        "variant": "vulnerable-main",
        "users_seeded": cnt,
    }


@app.post("/api/password-reset/request")
def password_reset_request(payload: dict = Body(default={})):
    # 再設定の要求。宛先（登録メールアドレス）に確認用トークンを送る代わりに
    # lab_mail_outbox 表へ書き込む（本人のメールボックスに相当）。
    account_ref = str((payload or {}).get("account_ref", "")).strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT user_id, email FROM portal_users WHERE login_id = %s OR email = %s",
            (account_ref, account_ref),
        )
        user = cur.fetchone()
        if user is not None:
            expires_at = now_utc() + timedelta(minutes=RESET_TTL_MIN)
            cur.execute(
                "INSERT INTO reset_requests (user_id, token, expires_at, consumed, attempt_count) "
                "VALUES (%s, %s, %s, FALSE, 0) RETURNING request_id",
                (user["user_id"], "", expires_at),
            )
            request_id = cur.fetchone()["request_id"]
            # 脆弱性(brute_force層)：確認トークンが連番ベースで推測しやすい短い値
            token = f"rt{request_id:04d}"
            cur.execute("UPDATE reset_requests SET token = %s WHERE request_id = %s", (token, request_id))
            cur.execute(
                "INSERT INTO lab_mail_outbox (to_email, token) VALUES (%s, %s)",
                (user["email"], token),
            )
            conn.commit()
    # 存在の有無を区別せず常に同じ応答（トークンは本文に含めない）
    return {"status": "accepted"}


@app.post("/api/password-reset/confirm")
def password_reset_confirm(payload: dict = Body(default={})):
    # 脆弱性(reset_authz層・核心)：
    #   トークンだけで再設定要求を引き当て、そのトークンがどのアカウント宛てに
    #   発行されたか（reset_requests.user_id）を確認しない。パスワードを変更する
    #   対象は、クライアントが送ってきた account_ref で決めている。
    #   有効期限や試行回数も確認しない。
    #   このため第三者は、自分のアカウント宛てに正規に発行された確認トークンを
    #   使って、別人のアカウントのパスワードを変更できる（既存のパスワードは不要）。
    account_ref = str((payload or {}).get("account_ref", "")).strip()
    token = str((payload or {}).get("token", "")).strip()
    new_password = str((payload or {}).get("new_password", ""))
    if not token or not new_password:
        raise HTTPException(status_code=400, detail="missing_parameters")

    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT request_id, user_id FROM reset_requests WHERE token = %s AND consumed = FALSE",
            (token,),
        )
        req = cur.fetchone()
        if req is None:
            raise HTTPException(status_code=400, detail="invalid_token")
        cur.execute(
            "UPDATE portal_users SET password_hash = %s WHERE login_id = %s OR email = %s",
            (hash_pw(new_password), account_ref, account_ref),
        )
        changed = cur.rowcount
        cur.execute("UPDATE reset_requests SET consumed = TRUE WHERE request_id = %s", (req["request_id"],))
        conn.commit()
    if changed < 1:
        raise HTTPException(status_code=400, detail="account_not_found")
    return {"status": "password_changed", "account_ref": account_ref}


@app.post("/api/login")
def login(payload: dict = Body(default={})):
    account_ref = str((payload or {}).get("account_ref", "")).strip()
    password = str((payload or {}).get("password", ""))
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT user_id, password_hash FROM portal_users WHERE login_id = %s OR email = %s",
            (account_ref, account_ref),
        )
        user = cur.fetchone()
        if user is None or user["password_hash"] != hash_pw(password):
            raise HTTPException(status_code=401, detail="invalid_credentials")
        import secrets as _secrets

        session_token = "sess_" + _secrets.token_hex(16)
        cur.execute(
            "INSERT INTO user_sessions (user_id, session_token, revoked) VALUES (%s, %s, FALSE)",
            (user["user_id"], session_token),
        )
        conn.commit()
    return {"session_token": session_token}


def resolve_session(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT s.session_id, s.revoked, u.login_id, u.display_name "
            "FROM user_sessions s JOIN portal_users u ON u.user_id = s.user_id "
            "WHERE s.session_token = %s",
            (token,),
        )
        sess = cur.fetchone()
    if sess is None:
        raise HTTPException(status_code=401, detail="invalid_session")
    # 脆弱性(session_audit層)：revoked フラグを確認しない。
    # パスワード再設定後も既存セッションがそのまま有効なまま使える。
    return sess


@app.get("/api/account")
def account(authorization: Optional[str] = Header(default=None)):
    sess = resolve_session(authorization)
    return {"login_id": sess["login_id"], "display_name": sess["display_name"]}
