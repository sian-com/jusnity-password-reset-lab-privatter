"""
教材用アカウント管理デモ（多層修正済み：solution ブランチ）。

main の4つの観点（reset_authz / brute_force / session_audit / infra_priv）に対する
修正解答。実在サービスの再現ではなく、教材用に創作した最小構成。
"""
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import Body, FastAPI, Header, HTTPException

DATABASE_URL = os.environ["DATABASE_URL"]
PWD_PEPPER = "lab_static_pepper_local_only"
RESET_TTL_MIN = 10
MAX_RESET_ATTEMPTS = 5  # 1つの再設定要求あたりの確認失敗の上限

app = FastAPI(title="Account Console Demo Lab", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def hash_pw(password: str) -> str:
    return hashlib.sha256((PWD_PEPPER + password).encode("utf-8")).hexdigest()


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def write_audit(cur, event_kind: str, target_ref: str, decision: str) -> None:
    # 監査記録には氏名・メール・トークン・パスワードを一切含めない（uid 参照のみ）。
    cur.execute(
        "INSERT INTO reset_audit_logs (event_kind, target_ref, decision) VALUES (%s, %s, %s)",
        (event_kind, target_ref, decision),
    )


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM portal_users")
        cnt = cur.fetchone()["cnt"]
    return {
        "status": "ok",
        "service": "jusnity-account-portal-lab",
        "variant": "hardened-solution",
        "users_seeded": cnt,
    }


@app.post("/api/password-reset/request")
def password_reset_request(payload: dict = Body(default={})):
    account_ref = str((payload or {}).get("account_ref", "")).strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT user_id, email FROM portal_users WHERE login_id = %s OR email = %s",
            (account_ref, account_ref),
        )
        user = cur.fetchone()
        if user is not None:
            # brute_force層（アカウント単位のロック）：直近の未使用要求がロック中（失敗上限に
            # 達し、かつ期限内）なら、新しいトークンを発行しない。新しい要求で失敗回数を
            # 数え直してロックを回避できないようにする。
            cur.execute(
                "SELECT attempt_count, expires_at FROM reset_requests "
                "WHERE user_id = %s AND consumed = FALSE ORDER BY request_id DESC LIMIT 1",
                (user["user_id"],),
            )
            latest = cur.fetchone()
            if latest is not None and latest["attempt_count"] >= MAX_RESET_ATTEMPTS and latest["expires_at"] >= now_utc():
                write_audit(cur, "request", f"uid:{user['user_id']}", "denied_locked")
                conn.commit()
                return {"status": "accepted"}
            expires_at = now_utc() + timedelta(minutes=RESET_TTL_MIN)
            # brute_force層：推測困難な乱数トークン（暗号学的に安全）
            token = secrets.token_urlsafe(32)
            cur.execute(
                "INSERT INTO reset_requests (user_id, token, expires_at, consumed, attempt_count) "
                "VALUES (%s, %s, %s, FALSE, 0)",
                (user["user_id"], token, expires_at),
            )
            # 確認トークンは本人の登録メールアドレス宛て（outbox）にだけ渡す。応答には含めない。
            cur.execute(
                "INSERT INTO lab_mail_outbox (to_email, token) VALUES (%s, %s)",
                (user["email"], token),
            )
            write_audit(cur, "request", f"uid:{user['user_id']}", "allowed")
            conn.commit()
    # 存在の有無を区別せず常に同じ応答
    return {"status": "accepted"}


@app.post("/api/password-reset/confirm")
def password_reset_confirm(payload: dict = Body(default={})):
    account_ref = str((payload or {}).get("account_ref", "")).strip()
    token = str((payload or {}).get("token", "")).strip()
    new_password = str((payload or {}).get("new_password", ""))
    if not token or not new_password:
        raise HTTPException(status_code=400, detail="missing_parameters")

    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT user_id FROM portal_users WHERE login_id = %s OR email = %s",
            (account_ref, account_ref),
        )
        user = cur.fetchone()
        if user is None:
            write_audit(cur, "confirm", "unknown", "denied_no_request")
            conn.commit()
            raise HTTPException(status_code=400, detail="invalid_token")
        uid = user["user_id"]
        target = f"uid:{uid}"

        # reset_authz層：対象は「このアカウント宛てに発行された未使用の要求」だけ。
        # クライアントが送る account_ref で引き当てはするが、パスワードを変える対象は
        # 常に reset_requests.user_id（＝トークンの発行先）に限定する。
        cur.execute(
            "SELECT request_id, token, expires_at, attempt_count "
            "FROM reset_requests WHERE user_id = %s AND consumed = FALSE "
            "ORDER BY request_id DESC LIMIT 1",
            (uid,),
        )
        req = cur.fetchone()
        if req is None:
            write_audit(cur, "confirm", target, "denied_no_request")
            conn.commit()
            raise HTTPException(status_code=400, detail="invalid_token")

        # brute_force層：失敗回数の上限でロック
        if req["attempt_count"] >= MAX_RESET_ATTEMPTS:
            write_audit(cur, "confirm", target, "denied_locked")
            conn.commit()
            raise HTTPException(status_code=429, detail="too_many_attempts")

        if req["expires_at"] < now_utc():
            write_audit(cur, "confirm", target, "denied_expired")
            conn.commit()
            raise HTTPException(status_code=400, detail="invalid_token")

        if not hmac.compare_digest(req["token"], token):
            cur.execute(
                "UPDATE reset_requests SET attempt_count = attempt_count + 1 WHERE request_id = %s",
                (req["request_id"],),
            )
            write_audit(cur, "confirm", target, "denied_bad_token")
            conn.commit()
            # 上限に達したら以降はロック応答
            if req["attempt_count"] + 1 >= MAX_RESET_ATTEMPTS:
                raise HTTPException(status_code=429, detail="too_many_attempts")
            raise HTTPException(status_code=400, detail="invalid_token")

        # 正規の確認：トークンの発行先アカウントのパスワードだけを変更し、単回使用で消費する
        cur.execute(
            "UPDATE portal_users SET password_hash = %s WHERE user_id = %s",
            (hash_pw(new_password), uid),
        )
        cur.execute("UPDATE reset_requests SET consumed = TRUE WHERE request_id = %s", (req["request_id"],))
        # session_audit層：再設定成功時に当該アカウントの既存セッションを無効化
        cur.execute("UPDATE user_sessions SET revoked = TRUE WHERE user_id = %s", (uid,))
        write_audit(cur, "confirm", target, "allowed")
        conn.commit()
    return {"status": "password_changed"}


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
        if user is None or not hmac.compare_digest(user["password_hash"], hash_pw(password)):
            raise HTTPException(status_code=401, detail="invalid_credentials")
        session_token = "sess_" + secrets.token_hex(16)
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
    # session_audit層：無効化されたセッションは拒否する
    if sess is None or sess["revoked"]:
        raise HTTPException(status_code=401, detail="invalid_session")
    return sess


@app.get("/api/account")
def account(authorization: Optional[str] = Header(default=None)):
    sess = resolve_session(authorization)
    return {"login_id": sess["login_id"], "display_name": sess["display_name"]}
