"""
教材用アカウント管理デモ（多層修正済み：solution ブランチ）。

main の4つの観点（reset_authz / brute_force / session_audit / infra_priv）に対する
修正解答。実在サービスの再現ではなく、教材用に創作した最小構成。
"""
import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import Body, FastAPI, Header, HTTPException

DATABASE_URL = os.environ["DATABASE_URL"]
PWD_PEPPER = "lab_static_pepper_local_only"
RESET_TTL_MIN = 10
MAX_FAILED_CONFIRMS = 5  # アカウント単位の確認失敗の上限（再設定要求をまたいで合算する）
LOCK_MIN = 15  # 上限に達したときのロック時間（分）
# 発行するトークンは secrets.token_urlsafe(32) の43文字。形の違う入力は照合せずに失敗として扱う。
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{20,128}")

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


def lock_user(cur, account_ref: str, mode: str = "UPDATE"):
    # ユーザー行をロックして、同じアカウントへの再設定要求・確認・ログインを直列化する。
    # （確認とログインが競合しても、旧パスワードで作ったセッションが残らないようにする）
    if not account_ref:
        return None
    cur.execute(
        "SELECT user_id, email, password_hash FROM portal_users "
        f"WHERE login_id = %s OR email = %s ORDER BY user_id LIMIT 1 FOR {mode}",
        (account_ref, account_ref),
    )
    return cur.fetchone()


def active_lock(cur, uid: int):
    cur.execute("SELECT failed_count, locked_until FROM reset_lockouts WHERE user_id = %s", (uid,))
    return cur.fetchone()


def is_locked(state, now: datetime) -> bool:
    return bool(state and state["locked_until"] is not None and state["locked_until"] > now)


def record_failure(cur, uid: int, state, now: datetime) -> bool:
    # brute_force層：失敗回数はアカウント単位で数え、再設定要求ごとには数え直さない。
    # ロックが明けた後は0から数え直す。上限に達したら True（以後ロック）。
    prev = 0
    if state and not (state["locked_until"] is not None and state["locked_until"] <= now):
        prev = state["failed_count"]
    failed = prev + 1
    locked_until = now + timedelta(minutes=LOCK_MIN) if failed >= MAX_FAILED_CONFIRMS else None
    cur.execute(
        "INSERT INTO reset_lockouts (user_id, failed_count, locked_until) VALUES (%s, %s, %s) "
        "ON CONFLICT (user_id) DO UPDATE SET failed_count = EXCLUDED.failed_count, "
        "locked_until = EXCLUDED.locked_until",
        (uid, failed, locked_until),
    )
    return locked_until is not None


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
        user = lock_user(cur, account_ref)
        if user is None:
            # 存在しない対象への要求も、入力値を残さずに拒否として記録する
            write_audit(cur, "request", "unknown", "denied_unknown_account")
            conn.commit()
            return {"status": "accepted"}
        uid = user["user_id"]
        target = f"uid:{uid}"
        now = now_utc()
        # brute_force層：ロック中は新しいトークンを発行しない（再要求でロックを回避させない）
        if is_locked(active_lock(cur, uid), now):
            write_audit(cur, "request", target, "denied_locked")
            conn.commit()
            return {"status": "accepted"}
        # 新しいトークンを発行したら、同じアカウントの古い未使用トークンは失効させる
        cur.execute("UPDATE reset_requests SET consumed = TRUE WHERE user_id = %s AND consumed = FALSE", (uid,))
        # brute_force層：推測困難な乱数トークン（暗号学的に安全）
        token = secrets.token_urlsafe(32)
        cur.execute(
            "INSERT INTO reset_requests (user_id, token, expires_at, consumed, attempt_count) "
            "VALUES (%s, %s, %s, FALSE, 0)",
            (uid, token, now + timedelta(minutes=RESET_TTL_MIN)),
        )
        # 確認トークンは本人の登録メールアドレス宛て（outbox）にだけ渡す。応答には含めない。
        cur.execute("INSERT INTO lab_mail_outbox (to_email, token) VALUES (%s, %s)", (user["email"], token))
        write_audit(cur, "request", target, "allowed")
        conn.commit()
    # 存在の有無を区別せず常に同じ応答
    return {"status": "accepted"}


@app.post("/api/password-reset/confirm")
def password_reset_confirm(payload: dict = Body(default={})):
    account_ref = str((payload or {}).get("account_ref", "")).strip()
    token = str((payload or {}).get("token", "")).strip()
    new_password = str((payload or {}).get("new_password", ""))

    with get_conn() as conn, conn.cursor() as cur:
        if not account_ref or not token or not new_password:
            write_audit(cur, "confirm", "unknown", "denied_invalid_input")
            conn.commit()
            raise HTTPException(status_code=400, detail="missing_parameters")

        user = lock_user(cur, account_ref)
        if user is None:
            write_audit(cur, "confirm", "unknown", "denied_unknown_account")
            conn.commit()
            raise HTTPException(status_code=400, detail="invalid_token")
        uid = user["user_id"]
        target = f"uid:{uid}"
        now = now_utc()

        # brute_force層：アカウント単位のロック中は、正しいトークンでも受け付けない
        state = active_lock(cur, uid)
        if is_locked(state, now):
            write_audit(cur, "confirm", target, "denied_locked")
            conn.commit()
            raise HTTPException(status_code=429, detail="too_many_attempts")

        # reset_authz層：照合の相手は「このアカウント宛てに発行された最新の未使用トークン」だけ。
        # パスワードを変える対象は常に reset_requests.user_id（＝トークンの発行先）に限定する。
        cur.execute(
            "SELECT request_id, user_id, token, expires_at FROM reset_requests "
            "WHERE user_id = %s AND consumed = FALSE ORDER BY request_id DESC LIMIT 1",
            (uid,),
        )
        req = cur.fetchone()
        token_ok = bool(
            req is not None
            and TOKEN_RE.fullmatch(token)
            and hmac.compare_digest(req["token"].encode("utf-8"), token.encode("utf-8"))
        )
        if not token_ok:
            locked_now = record_failure(cur, uid, state, now)
            write_audit(cur, "confirm", target, "denied_no_request" if req is None else "denied_bad_token")
            conn.commit()
            if locked_now:
                raise HTTPException(status_code=429, detail="too_many_attempts")
            raise HTTPException(status_code=400, detail="invalid_token")

        if req["expires_at"] <= now:
            write_audit(cur, "confirm", target, "denied_expired")
            conn.commit()
            raise HTTPException(status_code=400, detail="invalid_token")

        # 単回使用：未使用であることを条件に消費し、消費できた1件だけを成功とする
        cur.execute(
            "UPDATE reset_requests SET consumed = TRUE WHERE request_id = %s AND consumed = FALSE",
            (req["request_id"],),
        )
        if cur.rowcount != 1:
            conn.rollback()
            raise HTTPException(status_code=400, detail="invalid_token")
        cur.execute("UPDATE portal_users SET password_hash = %s WHERE user_id = %s", (hash_pw(new_password), req["user_id"]))
        # 同じアカウントのほかの未使用トークンも失効させる
        cur.execute("UPDATE reset_requests SET consumed = TRUE WHERE user_id = %s AND consumed = FALSE", (uid,))
        # session_audit層：再設定成功時に当該アカウントの既存セッションを無効化
        cur.execute("UPDATE user_sessions SET revoked = TRUE WHERE user_id = %s AND revoked = FALSE", (uid,))
        # 成功したら失敗回数を0に戻す
        cur.execute("UPDATE reset_lockouts SET failed_count = 0, locked_until = NULL WHERE user_id = %s", (uid,))
        write_audit(cur, "confirm", target, "allowed")
        conn.commit()
    return {"status": "password_changed"}


@app.post("/api/login")
def login(payload: dict = Body(default={})):
    account_ref = str((payload or {}).get("account_ref", "")).strip()
    password = str((payload or {}).get("password", ""))
    with get_conn() as conn, conn.cursor() as cur:
        # 再設定の確認と同じユーザー行ロックを共有ロックで取る。確認の途中なら完了を待ってから
        # 新しいパスワードハッシュで照合し、ログイン中に確認が始まれば確認側がこのセッションも失効させる。
        user = lock_user(cur, account_ref, mode="SHARE")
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
