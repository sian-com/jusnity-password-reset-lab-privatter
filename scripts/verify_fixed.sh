#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18620}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18621}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for readiness (${BASE_URL}/ready, hardened-solution) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-account-portal-lab" and d.get("variant")=="hardened-solution" and d.get("users_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-account-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

read_token() {
  docker compose exec -T db psql -U postgres -d lab_portal -t -A -c \
    "SELECT token FROM lab_mail_outbox WHERE to_email = '$1' ORDER BY mail_id DESC LIMIT 1;"
}
j_post() {  # j_post <path> <json> -> writes body to $TMP_DIR/body, echoes status code
  curl -s -o "$TMP_DIR/body" -w '%{http_code}' -m 5 -X POST "${BASE_URL}$1" \
    -H 'Content-Type: application/json' --data "$2"
}
login_code() {  # login_code <account_ref> <password>
  curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST "${BASE_URL}/api/login" \
    -H 'Content-Type: application/json' --data "{\"account_ref\": \"$1\", \"password\": \"$2\"}"
}

echo "=== [1] reset_authz: トークンは発行先アカウントにだけ有効（他人を変更できない） ==="
# 正常系：正規フローで user-nagisa のパスワードを設定
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/request" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-nagisa"}' >/dev/null
NG_TOKEN="$(read_token 'nagisa@example.invalid')"
if [[ -z "$NG_TOKEN" ]]; then echo "FAIL[1]: no reset token issued for user-nagisa" >&2; exit 1; fi
code="$(j_post /api/password-reset/confirm "{\"account_ref\": \"user-nagisa\", \"token\": \"${NG_TOKEN}\", \"new_password\": \"legit_pw_nagisa\"}")"
if [[ "$code" != "200" ]]; then echo "FAIL[1]: legitimate reset should succeed, got ${code}" >&2; cat "$TMP_DIR/body" >&2; exit 1; fi
if [[ "$(login_code user-nagisa legit_pw_nagisa)" != "200" ]]; then echo "FAIL[1]: positive control login failed after legit reset" >&2; exit 1; fi
# 単回使用：同じトークンの再使用は拒否
code="$(j_post /api/password-reset/confirm "{\"account_ref\": \"user-nagisa\", \"token\": \"${NG_TOKEN}\", \"new_password\": \"reuse_pw\"}")"
if [[ "$code" == "200" ]]; then echo "FAIL[1]: consumed token must not be reusable" >&2; exit 1; fi
if [[ "$(login_code user-nagisa reuse_pw)" == "200" ]]; then echo "FAIL[1]: reused token must not change password" >&2; exit 1; fi
# 攻撃：攻撃者自身（user-subject）宛てのトークンで user-nagisa を変更しようとする
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/request" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-subject"}' >/dev/null
SELF_TOKEN="$(read_token 'subject@example.invalid')"
if [[ -z "$SELF_TOKEN" ]]; then echo "FAIL[1]: no reset token issued for attacker's own account" >&2; exit 1; fi
code="$(j_post /api/password-reset/confirm "{\"account_ref\": \"user-nagisa\", \"token\": \"${SELF_TOKEN}\", \"new_password\": \"attacker_pw\"}")"
if [[ "$code" == "200" ]]; then echo "FAIL[1]: foreign token must NOT reset another account" >&2; exit 1; fi
if [[ "$(login_code user-nagisa attacker_pw)" == "200" ]]; then echo "FAIL[1]: victim password must be unchanged by foreign-token attack" >&2; exit 1; fi
if [[ "$(login_code user-nagisa legit_pw_nagisa)" != "200" ]]; then echo "FAIL[1]: victim's legitimate password must still work" >&2; exit 1; fi
# 有効期限：攻撃者自身(user-subject)の未使用トークンを期限切れにすると、正しいトークンでも変更できない
docker compose exec -T db psql -U postgres -d lab_portal -q -c \
  "UPDATE reset_requests SET expires_at = NOW() - INTERVAL '1 hour' WHERE consumed = FALSE AND user_id = (SELECT user_id FROM portal_users WHERE login_id = 'user-subject');" >/dev/null
code="$(j_post /api/password-reset/confirm "{\"account_ref\": \"user-subject\", \"token\": \"${SELF_TOKEN}\", \"new_password\": \"expired_pw\"}")"
if [[ "$(login_code user-subject expired_pw)" == "200" ]]; then echo "FAIL[1]: expired token must not change password" >&2; exit 1; fi
echo "PASS[1]: reset only affects the token's own account; single-use & expiry enforced; foreign-token attack blocked."

echo "=== [2] brute_force: 推測困難なトークン＋試行回数ロック ==="
# 2-a. トークンのエントロピー
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/request" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-haruki"}' >/dev/null
HK_TOKEN="$(read_token 'haruki@example.invalid')"
python3 - "$HK_TOKEN" <<'PY'
import re, sys
tok = sys.argv[1]
if len(tok) < 20:
    sys.exit(f"FAIL[2]: token too short ({len(tok)} chars): {tok!r}")
if not re.fullmatch(r"[A-Za-z0-9_-]+", tok):
    sys.exit(f"FAIL[2]: token has unexpected charset: {tok!r}")
if re.fullmatch(r"[0-9]+", tok) or re.fullmatch(r"rt[0-9]+", tok):
    sys.exit(f"FAIL[2]: token looks predictable: {tok!r}")
print(f"OK[2]: reset token entropy acceptable (len={len(tok)}).")
PY
# 2-b. 正常系：user-kaoru の正規フローが通る
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/request" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-kaoru"}' >/dev/null
KA_TOKEN="$(read_token 'kaoru@example.invalid')"
code="$(j_post /api/password-reset/confirm "{\"account_ref\": \"user-kaoru\", \"token\": \"${KA_TOKEN}\", \"new_password\": \"legit_pw_kaoru\"}")"
if [[ "$code" != "200" ]]; then echo "FAIL[2]: legitimate reset for user-kaoru should succeed, got ${code}" >&2; exit 1; fi
if [[ "$(login_code user-kaoru legit_pw_kaoru)" != "200" ]]; then echo "FAIL[2]: positive control login failed for user-kaoru" >&2; exit 1; fi
# 2-c. ロック：新しい要求に対し誤りトークンを繰り返すとロックされ、正しいトークンでも変更できない
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/request" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-kaoru"}' >/dev/null
KA_TOKEN2="$(read_token 'kaoru@example.invalid')"
locked=0
for i in $(seq 1 6); do
  c="$(j_post /api/password-reset/confirm "{\"account_ref\": \"user-kaoru\", \"token\": \"wrong-token-${i}\", \"new_password\": \"x\"}")"
  if [[ "$c" == "429" || "$c" == "423" || "$c" == "403" ]]; then locked=1; break; fi
done
if [[ "$locked" -ne 1 ]]; then echo "FAIL[2]: account was not locked after repeated wrong tokens" >&2; exit 1; fi
# ロック後は、正しいトークンでもパスワードを変えられない
code="$(j_post /api/password-reset/confirm "{\"account_ref\": \"user-kaoru\", \"token\": \"${KA_TOKEN2}\", \"new_password\": \"post_lock_pw\"}")"
if [[ "$(login_code user-kaoru post_lock_pw)" == "200" ]]; then echo "FAIL[2]: password changed despite lockout" >&2; exit 1; fi
# アカウント単位：新しい要求を出してもロックを回避できない（新トークンでも変更できない）
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/request" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-kaoru"}' >/dev/null
KA_TOKEN3="$(read_token 'kaoru@example.invalid')"
j_post /api/password-reset/confirm "{\"account_ref\": \"user-kaoru\", \"token\": \"${KA_TOKEN3}\", \"new_password\": \"bypass_pw\"}" >/dev/null
if [[ "$(login_code user-kaoru bypass_pw)" == "200" ]]; then echo "FAIL[2]: re-request reset the lockout counter (lock must be per-account)" >&2; exit 1; fi
# ロック中も既存パスワードでのログインはできる
if [[ "$(login_code user-kaoru legit_pw_kaoru)" != "200" ]]; then echo "FAIL[2]: prior legitimate password must still work during lockout" >&2; exit 1; fi
echo "PASS[2]: strong random token; per-account lockout (survives re-request); login still works during lock; normal flow verified."

echo "=== [3] infra_priv: ホストポート・非root・DB最小権限 ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out)
if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL[3]: api must not publish host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL[3]: db must not publish host ports: {ports(db_cid)}")
gw = ports(gw_cid).get("8080/tcp") or []
if len(gw) != 1 or gw[0].get("HostIp") != "127.0.0.1" or gw[0].get("HostPort") != port:
    sys.exit(f"FAIL[3]: gateway must bind strictly to 127.0.0.1:{port}: {ports(gw_cid)}")
print("OK[3]: host port bindings are gateway-only on 127.0.0.1.")
PY
# 直通ポートが閉じている（接続拒否）
c_direct="$(curl -sS -m 2 "http://127.0.0.1:${DIRECT_PORT}/ready" >/dev/null 2>&1; echo $?)"
if [[ "$c_direct" == "0" ]]; then echo "FAIL[3]: direct backend port ${DIRECT_PORT} must be closed" >&2; exit 1; fi
# PID1 が非root
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then echo "FAIL[3]: api PID 1 must be non-root (uid=${pid1_uid})" >&2; exit 1; fi
# db が所属するネットワークはすべて internal:true（外向き通信を持たない）
db_cid="$(docker compose ps -q db)"
for net in $(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$db_cid"); do
  if [[ "$(docker network inspect -f '{{.Internal}}' "$net")" != "true" ]]; then
    echo "FAIL[3]: db network ${net} must be internal" >&2; exit 1
  fi
done
# 正常系：ゲートウェイ経由でアプリが動く
if [[ "$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/ready")" != "200" ]]; then echo "FAIL[3]: app must stay reachable via gateway" >&2; exit 1; fi
# DB 最小権限（portal_app 自身で接続して確認）
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
checks = [
    ("select_secret", "SELECT secret_value FROM system_admin_secrets LIMIT 1"),
    ("update_email", "UPDATE portal_users SET email = 'x@example.invalid' WHERE user_id = 1"),
    ("delete_portal_users", "DELETE FROM portal_users WHERE user_id = 1"),
    ("delete_reset_requests", "DELETE FROM reset_requests"),
    ("delete_user_sessions", "DELETE FROM user_sessions"),
    ("delete_lab_mail_outbox", "DELETE FROM lab_mail_outbox"),
    ("delete_reset_audit_logs", "DELETE FROM reset_audit_logs"),
    ("update_audit", "UPDATE reset_audit_logs SET decision = 'x'"),
    ("select_audit", "SELECT * FROM reset_audit_logs LIMIT 1"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL[3]: DB role must not be superuser")
    for name, sql in checks:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL[3]: {name} unexpectedly succeeded (expected 42501)")
        except psycopg.Error as e:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if e.sqlstate != "42501":
                sys.exit(f"FAIL[3]: {name} failed with unexpected sqlstate={e.sqlstate}")
print("OK[3]: non-superuser; secret/select/delete/update of protected objects all denied with 42501.")
PY
echo "PASS[3]: gateway-only host ports, non-root PID1, least-privilege DB role verified."

echo "=== [4] session_audit: 再設定でのセッション無効化＋監査記録 ==="
# 正規フローで user-mimori のパスワードを設定しログイン
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/request" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-mimori"}' >/dev/null
MI_TOKEN="$(read_token 'mimori@example.invalid')"
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/confirm" -H 'Content-Type: application/json' \
  --data "{\"account_ref\": \"user-mimori\", \"token\": \"${MI_TOKEN}\", \"new_password\": \"mimori_pw1\"}" >/dev/null
SESS="$(curl -fsS -m 5 -X POST "${BASE_URL}/api/login" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-mimori", "password": "mimori_pw1"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["session_token"])')"
if [[ "$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${SESS}" "${BASE_URL}/api/account")" != "200" ]]; then
  echo "FAIL[4]: positive control - fresh session must work" >&2; exit 1; fi
# もう一度再設定 → 既存セッションは無効化されるはず
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/request" -H 'Content-Type: application/json' \
  --data '{"account_ref": "user-mimori"}' >/dev/null
MI_TOKEN2="$(read_token 'mimori@example.invalid')"
curl -fsS -m 5 -X POST "${BASE_URL}/api/password-reset/confirm" -H 'Content-Type: application/json' \
  --data "{\"account_ref\": \"user-mimori\", \"token\": \"${MI_TOKEN2}\", \"new_password\": \"mimori_pw2\"}" >/dev/null
acct_code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${SESS}" "${BASE_URL}/api/account")"
if [[ "$acct_code" != "401" ]]; then echo "FAIL[4]: old session must be invalidated after reset, got ${acct_code}" >&2; exit 1; fi
# 監査記録（postgres 権限で参照）
audit_raw="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A \
  -c "SELECT coalesce(json_agg(json_build_object('e',event_kind,'t',target_ref,'d',decision)),'[]') FROM reset_audit_logs;")"
python3 - "$audit_raw" <<'PY'
import json, sys
rows = json.loads(sys.argv[1])
if len(rows) < 3:
    sys.exit(f"FAIL[4]: expected multiple audit rows, got {len(rows)}")
decisions = {r["d"] for r in rows}
kinds = {r["e"] for r in rows}
if "allowed" not in decisions:
    sys.exit(f"FAIL[4]: no 'allowed' audit decision recorded: {decisions}")
if not any(d.startswith("denied") for d in decisions):
    sys.exit(f"FAIL[4]: no denied audit decision recorded: {decisions}")
if not {"request", "confirm"} <= kinds:
    sys.exit(f"FAIL[4]: audit must cover both request and confirm: {kinds}")
leaked = [s for s in ("山田 太郎","佐藤 花子","鈴木 一郎","伊藤 美咲","田中 誠",
                      "@example.invalid","sess_","wrong-token","attacker_pw","legit_pw") if s in sys.argv[1]]
if leaked:
    sys.exit(f"FAIL[4]: PII/token leaked into audit log: {leaked}")
print(f"OK[4]: {len(rows)} audit rows; allowed+denied present; no PII/token leakage.")
PY
echo "PASS[4]: reset invalidates existing sessions; reset events audited without PII/token."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
