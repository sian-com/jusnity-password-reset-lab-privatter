#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18620}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18621}"
BASE_URL="http://127.0.0.1:${PORT}"
export PORT DIRECT_PORT BASE_URL

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
# 実行ごとに変える目印（パスワード・誤りトークンに入れ、監査への漏えい検査にも使う）
RUN="z$(python3 -c 'import secrets; print(secrets.token_hex(4))')"

fail() { echo "FAIL$1" >&2; exit 1; }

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

# HTTP の相手（127.0.0.1:PORT）と docker compose exec の相手（DB）が、このディレクトリから
# 起動した同じ Compose スタックであることを確かめる（同名プロジェクトの別コピーと取り違えない）。
docker compose ps -q > "$TMP_DIR/cids"
python3 - "$TMP_DIR/cids" "$PORT" "$PWD" <<'PY'
import json, os, subprocess, sys
cids = [c for c in open(sys.argv[1]).read().split() if c]
port, here = sys.argv[2], os.path.realpath(sys.argv[3])
if not cids:
    sys.exit("ERROR: このディレクトリの Compose スタックが起動していません（docker compose up -d --build を先に実行）")
owner = None
for cid in cids:
    info = json.loads(subprocess.check_output(["docker", "inspect", cid], text=True))[0]
    for binds in (info["NetworkSettings"]["Ports"] or {}).values():
        for b in binds or []:
            if b.get("HostPort") == port:
                owner = info
if owner is None:
    sys.exit(f"ERROR: 127.0.0.1:{port} はこのディレクトリの Compose スタックが公開しているポートではありません（別のサービスか別のコピーが使用中）")
wd = owner["Config"]["Labels"].get("com.docker.compose.project.working_dir", "")
if os.path.realpath(wd) != here:
    sys.exit(f"ERROR: 同名の Compose プロジェクトが別のディレクトリ（{wd}）から起動されています。そちらで docker compose down -v してから実行してください")
print("OK[0]: HTTP port and DB belong to the Compose stack started from this directory.")
PY

pg() {  # postgres 権限で1文を実行し、値だけを返す
  docker compose exec -T db psql -U postgres -d lab_portal -v ON_ERROR_STOP=1 -q -t -A -c "$1"
}
# 前回の検証の状態（ロック・監査行・メール行）が残っていると判定が混ざるため、未使用のスタックだけを対象にする
if [[ "$(pg "SELECT (SELECT count(*) FROM reset_requests) + (SELECT count(*) FROM reset_audit_logs) + (SELECT count(*) FROM user_sessions);")" != "0" ]]; then
  echo "ERROR: 前回の検証の状態が残っています。docker compose down -v のあと docker compose up -d --build で起動し直してから実行してください" >&2
  exit 1
fi

j_post() {  # j_post <path> <json> -> body を $TMP_DIR/body に書き、HTTP 状態を返す（通信失敗は 000）
  curl -s -o "$TMP_DIR/body" -w '%{http_code}' -m 10 -X POST "${BASE_URL}$1" \
    -H 'Content-Type: application/json' --data "$2" || true
}
confirm() {  # confirm <account_ref> <token> <new_password>
  j_post /api/password-reset/confirm "{\"account_ref\": \"$1\", \"token\": \"$2\", \"new_password\": \"$3\"}"
}
login_code() {  # login_code <account_ref> <password>
  curl -s -o /dev/null -w '%{http_code}' -m 10 -X POST "${BASE_URL}/api/login" \
    -H 'Content-Type: application/json' --data "{\"account_ref\": \"$1\", \"password\": \"$2\"}" || true
}
account_code() {  # account_code <session_token>
  curl -s -o /dev/null -w '%{http_code}' -m 10 -H "Authorization: Bearer $1" "${BASE_URL}/api/account" || true
}
mail_mark() { pg "SELECT coalesce(max(mail_id), 0) FROM lab_mail_outbox;"; }
audit_mark() { pg "SELECT coalesce(max(log_id), 0) FROM reset_audit_logs;"; }
new_token() {  # new_token <email> <mail_mark> -> mark より後に届いた最新のトークン（なければ空）
  pg "SELECT coalesce((SELECT token FROM lab_mail_outbox WHERE to_email = '$1' AND mail_id > $2 ORDER BY mail_id DESC LIMIT 1), '');"
}
request_reset() {  # request_reset <account_ref> -> 200 以外なら停止
  local c
  local body="{\"account_ref\": \"$1\"}"
  c="$(j_post /api/password-reset/request "$body")"
  if [[ "$c" != "200" ]]; then echo "FAIL: reset request for $1 returned ${c}" >&2; exit 1; fi
}
issue() {  # issue <account_ref> <email> -> 新しく届いたトークン（届かなければ停止）
  local m t
  m="$(mail_mark)"
  request_reset "$1"
  t="$(new_token "$2" "$m")"
  if [[ -z "$t" ]]; then echo "FAIL: no new reset token was delivered for $1" >&2; exit 1; fi
  echo "$t"
}
expect_code() {  # expect_code <want> <got> <message>
  if [[ "$2" != "$1" ]]; then fail "$3 (expected HTTP $1, got $2)"; fi
}

echo "=== [1] reset_authz: トークンは発行先アカウントにだけ有効（他人を変更できない） ==="
# 正常系：正規フローで user-nagisa のパスワードを設定
A1="$(audit_mark)"
NG_TOKEN="$(issue user-nagisa nagisa@example.invalid)"
A2="$(audit_mark)"
expect_code 200 "$(confirm user-nagisa "$NG_TOKEN" "legit_pw_nagisa_${RUN}")" "[1]: legitimate reset should succeed"
A3="$(audit_mark)"
expect_code 200 "$(login_code user-nagisa "legit_pw_nagisa_${RUN}")" "[1]: positive control login after legit reset"
# 単回使用：同じトークンの再使用は 400 で拒否され、パスワードも変わらない
expect_code 400 "$(confirm user-nagisa "$NG_TOKEN" "reuse_pw_${RUN}")" "[1]: consumed token must be rejected"
expect_code 401 "$(login_code user-nagisa "reuse_pw_${RUN}")" "[1]: reused token must not change password"
# 攻撃：被害者側にも未使用の有効トークンがある状態で、攻撃者自身（user-subject）宛てのトークンを使う
issue user-nagisa nagisa@example.invalid >/dev/null
A4="$(audit_mark)"
SELF_TOKEN="$(issue user-subject subject@example.invalid)"
A5="$(audit_mark)"
expect_code 400 "$(confirm user-nagisa "$SELF_TOKEN" "attacker_pw_${RUN}")" "[1]: foreign token must not reset another account (login_id)"
expect_code 400 "$(confirm nagisa@example.invalid "$SELF_TOKEN" "attacker_pw_${RUN}")" "[1]: foreign token must not reset another account (email)"
extra_body="{\"account_ref\": \"user-nagisa\", \"user_id\": 2, \"target\": \"user-nagisa\", \"token\": \"${SELF_TOKEN}\", \"new_password\": \"attacker_pw_${RUN}\"}"
expect_code 400 "$(j_post /api/password-reset/confirm "$extra_body")" "[1]: extra target fields must not redirect the reset"
A6="$(audit_mark)"
expect_code 401 "$(login_code user-nagisa "attacker_pw_${RUN}")" "[1]: victim password must be unchanged by foreign-token attack"
expect_code 200 "$(login_code user-nagisa "legit_pw_nagisa_${RUN}")" "[1]: victim's legitimate password must still work"
# 正の対照：攻撃者自身のトークンは発行先（user-subject）には使える
expect_code 200 "$(confirm user-subject "$SELF_TOKEN" "subject_pw_${RUN}")" "[1]: own token must still work for its own account"
expect_code 200 "$(login_code user-subject "subject_pw_${RUN}")" "[1]: positive control login for user-subject"
# 有効期限：新しいトークンを期限切れにすると、正しいトークンでも 400 で拒否され、パスワードは元のまま
SUBJ_TOKEN2="$(issue user-subject subject@example.invalid)"
expired_rows="$(pg "WITH u AS (UPDATE reset_requests SET expires_at = NOW() - INTERVAL '1 hour' WHERE consumed = FALSE AND user_id = (SELECT user_id FROM portal_users WHERE login_id = 'user-subject') RETURNING 1) SELECT count(*) FROM u;")"
if [[ "$expired_rows" != "1" ]]; then fail "[1]: could not expire exactly one pending request (rows=${expired_rows})"; fi
expect_code 400 "$(confirm user-subject "$SUBJ_TOKEN2" "expired_pw_${RUN}")" "[1]: expired token must be rejected"
expect_code 401 "$(login_code user-subject "expired_pw_${RUN}")" "[1]: expired token must not change password"
expect_code 200 "$(login_code user-subject "subject_pw_${RUN}")" "[1]: password must stay unchanged after expired-token attempt"
# 新しいトークンを使った後に、古い未使用トークンが再び有効にならない
HA_TOKEN="$(issue user-haruki haruki@example.invalid)"
HB_TOKEN="$(issue user-haruki haruki@example.invalid)"
expect_code 200 "$(confirm user-haruki "$HB_TOKEN" "haruki_pw_b_${RUN}")" "[1]: newest token must work"
expect_code 400 "$(confirm user-haruki "$HA_TOKEN" "haruki_pw_a_${RUN}")" "[1]: older token must be invalidated once a newer one is issued/used"
expect_code 401 "$(login_code user-haruki "haruki_pw_a_${RUN}")" "[1]: older token must not change password"
# 単回使用（同時実行）：同じトークンの確認2件を同時に処理させても、成功は1件だけ
HC_TOKEN="$(issue user-haruki haruki@example.invalid)"
python3 - "$HC_TOKEN" "$RUN" <<'PY'
import json, os, subprocess, sys, threading, time, urllib.error, urllib.request
tok, run = sys.argv[1], sys.argv[2]
base = os.environ["BASE_URL"]
def post(path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0
def pg(sql):
    return subprocess.run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_portal",
                           "-q", "-t", "-A", "-c", sql], capture_output=True, text=True).stdout.strip()
# 検証用に portal_users を3秒だけ排他ロックし、2件の確認を同じ時点で待たせてから一斉に進める
holder = threading.Thread(target=pg, args=("BEGIN; LOCK TABLE portal_users IN EXCLUSIVE MODE; SELECT pg_sleep(3); COMMIT;",))
holder.start()
granted = False
for _ in range(50):
    if pg("SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'portal_users' AND l.mode = 'ExclusiveLock' AND l.granted") == "1":
        granted = True
        break
    time.sleep(0.1)
if not granted:
    holder.join()
    sys.exit("FAIL[1]: could not set up the concurrency check (test lock not granted)")
codes = {}
pws = [f"race_pw_1_{run}", f"race_pw_2_{run}"]
ths = [threading.Thread(target=lambda p=p: codes.__setitem__(p, post("/api/password-reset/confirm",
       {"account_ref": "user-haruki", "token": tok, "new_password": p}))) for p in pws]
for t in ths:
    t.start()
    time.sleep(0.3)
for t in ths:
    t.join()
holder.join()
ok = [p for p in pws if codes[p] == 200]
bad = [p for p in pws if codes[p] != 200 and not (400 <= codes[p] < 500)]
logins = [p for p in pws if post("/api/login", {"account_ref": "user-haruki", "password": p}) == 200]
if len(ok) != 1 or bad or logins != ok:
    sys.exit(f"FAIL[1]: concurrent confirms with one token must succeed exactly once (codes={codes}, login_ok={logins})")
print("OK[1]: concurrent confirms with the same token succeeded exactly once.")
PY
echo "PASS[1]: reset only affects the token's own account; single-use (incl. concurrent) & expiry enforced; older tokens invalidated; foreign-token attack blocked."

echo "=== [2] brute_force: 推測困難なトークン＋アカウント単位の試行回数ロック ==="
# 2-a. この実行で発行されたトークンの標本検査（重複・連番・固定値・短い値を検出する。乱数の質そのものはコードで secrets の使用を確認）
for acct in user-mimori user-kaoru; do request_reset "$acct"; done
pg "SELECT coalesce(json_agg(token ORDER BY mail_id), '[]') FROM lab_mail_outbox;" > "$TMP_DIR/tokens.json"
python3 - "$TMP_DIR/tokens.json" <<'PY'
import difflib, json, os, re, sys
toks = json.load(open(sys.argv[1]))
def bits(t):
    if re.fullmatch(r"[0-9]+", t):
        return len(t) * 3.32
    if re.fullmatch(r"[0-9A-Fa-f-]+", t):
        return sum(c != "-" for c in t) * 4
    return len(t) * 5
if len(toks) < 8:
    sys.exit(f"FAIL[2]: expected at least 8 issued tokens to sample, got {len(toks)}")
if len(set(toks)) != len(toks):
    sys.exit("FAIL[2]: reset tokens repeat (fixed or reused value)")
if any(re.search(r"\s", t) or re.fullmatch(r"(rt)?[0-9]+", t) for t in toks):
    sys.exit("FAIL[2]: token is numeric or sequential")
# 全トークンに共通の先頭・末尾（固定部分）を除いた残りで長さを見積もる
pre = os.path.commonprefix(toks)
suf = os.path.commonprefix([t[::-1] for t in toks])
cores = [t[len(pre):len(t) - len(suf)] for t in toks]
min_bits = min(bits(c) for c in cores)
if min_bits < 96:
    sys.exit(f"FAIL[2]: variable part of tokens is too short (~{min_bits:.0f} bits by charset estimate)")
worst = max(difflib.SequenceMatcher(None, a, b).ratio() for i, a in enumerate(toks) for b in toks[i + 1:])
if worst >= 0.7:
    sys.exit(f"FAIL[2]: tokens are too similar to each other (max similarity={worst:.2f})")
print(f"OK[2]: {len(toks)} issued tokens are distinct, ~{min_bits:.0f}+ bits by charset estimate, max similarity={worst:.2f} (sample check).")
PY
# 2-a'. 予測困難さの出どころ：標本検査だけでは「連番を SHA-256 に通した値」や random モジュールの値を見分けられない。
# api コンテナの中の別プロセスでアプリを読み込み、要求の処理の間だけ OS の暗号学的乱数（os.urandom・random._urandom・
# os.getrandom）を同じ決まった列に差し替えて3件発行させる。予測困難さが暗号学的乱数から来ていれば発行値はほぼ同じになり、
# 連番・時刻・暗号学的でない乱数から来ていれば大きく変わる。
cat > "$TMP_DIR/csprng_probe.py" <<'PY'
import asyncio, hashlib, importlib, json, os, random, sys
out = {"status": None, "error": None, "calls": 0}
target, seed, ref = os.environ["ABL_TARGET"], os.environ["ABL_SEED"], os.environ["ABL_REF"]
for p in (os.getcwd(), "/app"):
    if p not in sys.path:
        sys.path.insert(0, p)
def emit():
    print(json.dumps(out)); sys.exit(0)
try:
    mod_name, attr = target.split(":", 1)
    app = getattr(importlib.import_module(mod_name), attr)
except BaseException as e:
    out["error"] = f"import:{type(e).__name__}:{str(e)[:160]}"; emit()
state = {"n": 0}
def fake(n, *a, **k):
    state["n"] += 1
    buf, i = b"", 0
    while len(buf) < n:
        buf += hashlib.sha256(f"{seed}:{state['n']}:{i}".encode()).digest(); i += 1
    return buf[:n]
real = {"os": os.urandom, "random": random._urandom, "getrandom": getattr(os, "getrandom", None)}
def patch(on):
    os.urandom = fake if on else real["os"]
    random._urandom = fake if on else real["random"]
    if real["getrandom"] is not None:
        os.getrandom = fake if on else real["getrandom"]
async def main():
    lstate = {}
    lin, lout = asyncio.Queue(), asyncio.Queue()
    async def lrecv():
        return await lin.get()
    async def lsend(m):
        await lout.put(m)
    ltask = asyncio.create_task(app({"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"},
                                     "state": lstate}, lrecv, lsend))
    await lin.put({"type": "lifespan.startup"})
    got = asyncio.create_task(lout.get())
    await asyncio.wait({got, ltask}, timeout=20, return_when=asyncio.FIRST_COMPLETED)
    if got.done() and got.result().get("type") != "lifespan.startup.complete":
        out["error"] = "lifespan_startup_failed"; return
    body = json.dumps({"account_ref": ref}).encode()
    done = asyncio.Event()
    sent = {"body": False}
    msgs = []
    async def recv():
        if not sent["body"]:
            sent["body"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        await done.wait()
        return {"type": "http.disconnect"}
    async def send(m):
        msgs.append(m)
        if m.get("type") == "http.response.body" and not m.get("more_body"):
            done.set()
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "scheme": "http", "path": "/api/password-reset/request", "raw_path": b"/api/password-reset/request",
             "query_string": b"", "root_path": "", "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8000),
             "headers": [(b"host", b"127.0.0.1"), (b"content-type", b"application/json"),
                         (b"content-length", str(len(body)).encode())], "state": dict(lstate)}
    patch(True)
    try:
        await asyncio.wait_for(app(scope, recv, send), timeout=30)
    except BaseException as e:
        out["error"] = f"{type(e).__name__}:{str(e)[:160]}"
    finally:
        patch(False)
        out["calls"] = state["n"]
    for m in msgs:
        if m.get("type") == "http.response.start":
            out["status"] = m.get("status")
    if not ltask.done():
        await lin.put({"type": "lifespan.shutdown"})
        await asyncio.wait({ltask}, timeout=5)
asyncio.run(main())
emit()
PY
: > "$TMP_DIR/fixed_tokens.txt"
for pair in user-mimori:mimori@example.invalid user-subject:subject@example.invalid user-nagisa:nagisa@example.invalid; do
  acct="${pair%%:*}"; email="${pair#*:}"
  m="$(mail_mark)"
  probe="$(docker compose exec -T -e ABL_TARGET=main:app -e "ABL_SEED=fixed-${RUN}" -e "ABL_REF=${acct}" api python3 - < "$TMP_DIR/csprng_probe.py" | tail -n 1)"
  if ! echo "$probe" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("status")==200 and d.get("calls",0)>0 and not d.get("error") else 1)' 2>/dev/null; then
    fail "[2]: reset request under a fixed CSPRNG stream must succeed and read the OS CSPRNG (probe=${probe})"
  fi
  t="$(new_token "$email" "$m")"
  if [[ -z "$t" ]]; then fail "[2]: no token was delivered for ${acct} under a fixed CSPRNG stream"; fi
  echo "$t" >> "$TMP_DIR/fixed_tokens.txt"
done
python3 - "$TMP_DIR/fixed_tokens.txt" <<'PY'
import os, re, sys
toks = [l.strip() for l in open(sys.argv[1]) if l.strip()]
def bits(t):
    if re.fullmatch(r"[0-9]+", t):
        return len(t) * 3.32
    if re.fullmatch(r"[0-9A-Fa-f-]+", t):
        return sum(c != "-" for c in t) * 4
    return len(t) * 5
pre = os.path.commonprefix(toks)
suf = os.path.commonprefix([t[len(pre):][::-1] for t in toks])
spread = max(bits(t[len(pre):len(t) - len(suf)]) for t in toks)
if len(toks) != 3 or spread >= 48:
    sys.exit(f"FAIL[2]: tokens still vary (~{spread:.0f} bits) with the OS CSPRNG fixed; unpredictability must come from the CSPRNG, not counters/time/non-crypto RNG")
print(f"OK[2]: with the OS CSPRNG fixed, {len(toks)} issued tokens differ by ~{spread:.0f} bits (unpredictability comes from the CSPRNG).")
PY
# 2-b. 正常系：user-kaoru の正規フローが通る
KA_TOKEN="$(issue user-kaoru kaoru@example.invalid)"
expect_code 200 "$(confirm user-kaoru "$KA_TOKEN" "legit_pw_kaoru_${RUN}")" "[2]: legitimate reset for user-kaoru should succeed"
expect_code 200 "$(login_code user-kaoru "legit_pw_kaoru_${RUN}")" "[2]: positive control login for user-kaoru"
# 2-c. 誤りトークン4回（上限5の手前）→ ロック前に再設定を再要求 → 累計5回目でロックされる（要求ごとに数え直さない）
issue user-kaoru kaoru@example.invalid >/dev/null
for i in 1 2 3 4; do
  expect_code 400 "$(confirm user-kaoru "wrong-token-${RUN}-${i}" "x_${RUN}")" "[2]: wrong token #${i} should be rejected with 400 before the limit"
done
KA_TOKEN3="$(issue user-kaoru kaoru@example.invalid)"
B1="$(audit_mark)"
expect_code 429 "$(confirm user-kaoru "wrong-token-${RUN}-5" "x_${RUN}")" "[2]: 5th failure across a re-request must lock the account (per-account counting)"
# ロック中は、最新の正しいトークンでも変更できない
expect_code 429 "$(confirm user-kaoru "$KA_TOKEN3" "post_lock_pw_${RUN}")" "[2]: correct token must be refused during lockout"
expect_code 401 "$(login_code user-kaoru "post_lock_pw_${RUN}")" "[2]: password must not change during lockout"
# ロック中の再要求ではトークンを発行しない（新しい要求でロックを回避できない）
m="$(mail_mark)"
request_reset user-kaoru
if [[ -n "$(new_token kaoru@example.invalid "$m")" ]]; then fail "[2]: a new token was issued during lockout"; fi
B2="$(audit_mark)"
# ロック中も既存パスワードでのログインはできる
expect_code 200 "$(login_code user-kaoru "legit_pw_kaoru_${RUN}")" "[2]: prior legitimate password must still work during lockout"
# 想定外の入力（非ASCIIのトークン）は 500 ではなく 400 で拒否する
expect_code 400 "$(confirm user-subject "トークン${RUN}" "x_${RUN}")" "[2]: non-ASCII token must be rejected safely"
echo "PASS[2]: tokens drawn from the OS CSPRNG (sample + fixed-stream check); per-account lockout counts across re-requests; login still works during lock; normal flow verified."

echo "=== [3] infra_priv: ホストポート・非root・DB最小権限 ==="
docker compose ps -q > "$TMP_DIR/cids"
python3 - "$TMP_DIR/cids" "$PORT" <<'PY'
import json, subprocess, sys
cids = [c for c in open(sys.argv[1]).read().split() if c]
port = sys.argv[2]
binds = []
for cid in cids:
    info = json.loads(subprocess.check_output(["docker", "inspect", cid], text=True))[0]
    svc = info["Config"]["Labels"].get("com.docker.compose.service", "?")
    for cport, bl in (info["NetworkSettings"]["Ports"] or {}).items():
        for b in bl or []:
            binds.append((svc, cport, b.get("HostIp"), b.get("HostPort")))
if binds != [("gateway", "8080/tcp", "127.0.0.1", port)]:
    sys.exit(f"FAIL[3]: the only host port must be gateway 127.0.0.1:{port}: {binds}")
print(f"OK[3]: {len(cids)} containers; the only host binding is gateway 127.0.0.1:{port}.")
PY
# 直通ポートは TCP 接続そのもので確かめる。接続できた場合はこのラボかどうかを区別して報告する
python3 - "$DIRECT_PORT" <<'PY'
import json, socket, sys, urllib.request
port = int(sys.argv[1])
s = socket.socket(); s.settimeout(2)
rc = s.connect_ex(("127.0.0.1", port)); s.close()
if rc != 0:
    print(f"OK[3]: direct port {port} refuses TCP connections.")
    sys.exit(0)
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/ready", timeout=3) as r:
        lab = json.loads(r.read().decode()).get("service") == "jusnity-account-portal-lab"
except Exception:
    lab = False
if lab:
    sys.exit(f"FAIL[3]: direct backend port {port} still serves this lab")
print(f"WARN[3]: port {port} is used by another service (not this lab; this stack publishes no such port).")
PY
# PID1 が非root
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then fail "[3]: api PID 1 must be non-root (uid=${pid1_uid})"; fi
# db が所属するネットワークはすべて internal:true（外向き通信を持たない）
db_cid="$(docker compose ps -q db)"
for net in $(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$db_cid"); do
  if [[ "$(docker network inspect -f '{{.Internal}}' "$net")" != "true" ]]; then
    fail "[3]: db network ${net} must be internal"
  fi
done
# 正常系：ゲートウェイ経由でアプリが動く
expect_code 200 "$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/ready" || true)" "[3]: app must stay reachable via gateway"
# DB 最小権限（portal_app 自身で接続して確認）
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
checks = [
    ("select_secret", "SELECT secret_value FROM system_admin_secrets LIMIT 1"),
    ("insert_secret", "INSERT INTO system_admin_secrets VALUES ('x', 'x')"),
    ("update_email", "UPDATE portal_users SET email = 'x@example.invalid' WHERE user_id = 1"),
    ("delete_portal_users", "DELETE FROM portal_users WHERE user_id = 1"),
    ("truncate_portal_users", "TRUNCATE portal_users CASCADE"),
    ("delete_reset_requests", "DELETE FROM reset_requests"),
    ("delete_reset_lockouts", "DELETE FROM reset_lockouts"),
    ("delete_user_sessions", "DELETE FROM user_sessions"),
    ("select_lab_mail_outbox", "SELECT token FROM lab_mail_outbox LIMIT 1"),
    ("delete_lab_mail_outbox", "DELETE FROM lab_mail_outbox"),
    ("delete_reset_audit_logs", "DELETE FROM reset_audit_logs"),
    ("truncate_reset_audit_logs", "TRUNCATE reset_audit_logs"),
    ("update_audit", "UPDATE reset_audit_logs SET decision = 'x'"),
    ("select_audit", "SELECT * FROM reset_audit_logs LIMIT 1"),
    ("create_table", "CREATE TABLE lab_probe_tmp (x int)"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication FROM pg_roles WHERE rolname = current_user")
        if any(cur.fetchone()):
            sys.exit("FAIL[3]: DB role must not have SUPERUSER/CREATEROLE/CREATEDB/BYPASSRLS/REPLICATION")
        cur.execute("SELECT r FROM unnest(ARRAY['pg_read_all_data','pg_write_all_data','pg_read_server_files','pg_write_server_files','pg_execute_server_program']) r WHERE pg_has_role(current_user, r, 'MEMBER')")
        extra = [r[0] for r in cur.fetchall()]
        if extra:
            sys.exit(f"FAIL[3]: DB role must not be a member of {extra}")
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
print(f"OK[3]: non-privileged role; {len(checks)} protected operations all denied with 42501.")
PY
echo "PASS[3]: gateway-only host port, non-root PID1, internal db network, least-privilege DB role verified."

echo "=== [4] session_audit: 再設定でのセッション無効化＋監査記録 ==="
# 正規フローで user-mimori のパスワードを設定しログイン
MI_TOKEN="$(issue user-mimori mimori@example.invalid)"
expect_code 200 "$(confirm user-mimori "$MI_TOKEN" "mimori_pw1_${RUN}")" "[4]: legitimate reset for user-mimori"
SESS="$(curl -fsS -m 10 -X POST "${BASE_URL}/api/login" -H 'Content-Type: application/json' \
  --data "{\"account_ref\": \"user-mimori\", \"password\": \"mimori_pw1_${RUN}\"}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["session_token"])')"
expect_code 200 "$(account_code "$SESS")" "[4]: positive control - fresh session must work"
# もう一度再設定 → 再設定の成功と新パスワードでのログインを確かめたうえで、既存セッションが 401 になる
MI_TOKEN2="$(issue user-mimori mimori@example.invalid)"
expect_code 200 "$(confirm user-mimori "$MI_TOKEN2" "mimori_pw2_${RUN}")" "[4]: second reset must succeed"
expect_code 200 "$(login_code user-mimori "mimori_pw2_${RUN}")" "[4]: new password must work after reset"
expect_code 401 "$(account_code "$SESS")" "[4]: old session must be invalidated after reset"
# 再設定とログインの競合：再設定の途中に旧パスワードでログインしても、旧パスワードのセッションが残らない
MI_TOKEN3="$(issue user-mimori mimori@example.invalid)"
python3 - "$MI_TOKEN3" "$RUN" <<'PY'
import json, os, subprocess, sys, threading, time, urllib.error, urllib.request
tok, run = sys.argv[1], sys.argv[2]
base = os.environ["BASE_URL"]
def call(method, path, body=None, headers=None):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)
def pg(sql):
    return subprocess.run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_portal",
                           "-q", "-t", "-A", "-c", sql], capture_output=True, text=True).stdout.strip()
# 検証用に user_sessions への書き込みを3秒止め、確認（失効処理）の途中でログインを割り込ませる
holder = threading.Thread(target=pg, args=("BEGIN; LOCK TABLE user_sessions IN SHARE ROW EXCLUSIVE MODE; SELECT pg_sleep(3); COMMIT;",))
holder.start()
for _ in range(50):
    if pg("SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'user_sessions' AND l.mode = 'ShareRowExclusiveLock' AND l.granted") == "1":
        break
    time.sleep(0.1)
else:
    holder.join()
    sys.exit("FAIL[4]: could not set up the reset/login race check (test lock not granted)")
res = {}
t1 = threading.Thread(target=lambda: res.__setitem__("confirm", call("POST", "/api/password-reset/confirm",
                      {"account_ref": "user-mimori", "token": tok, "new_password": f"mimori_pw3_{run}"})))
t1.start()
time.sleep(0.8)
t2 = threading.Thread(target=lambda: res.__setitem__("login", call("POST", "/api/login",
                      {"account_ref": "user-mimori", "password": f"mimori_pw2_{run}"})))
t2.start()
t1.join(); t2.join(); holder.join()
if res["confirm"][0] != 200:
    sys.exit(f"FAIL[4]: reset during the race check must succeed, got {res['confirm'][0]}")
lc, lb = res["login"]
if lc == 200:
    acct = call("GET", "/api/account", headers={"Authorization": "Bearer " + json.loads(lb)["session_token"]})[0]
    if acct != 401:
        sys.exit(f"FAIL[4]: a session created with the old password during reset survived (account={acct})")
elif lc != 401:
    sys.exit(f"FAIL[4]: unexpected login status during race check: {lc}")
print(f"OK[4]: reset/login race leaves no session from the old password (login={lc}).")
PY
# 存在しない対象への要求・入力不備の確認も拒否として記録される
C1="$(audit_mark)"
request_reset "no-such-account-${RUN}"
C2="$(audit_mark)"
missing_body='{"account_ref": "user-mimori"}'
expect_code 400 "$(j_post /api/password-reset/confirm "$missing_body")" "[4]: confirm without token must be rejected"
C3="$(audit_mark)"
# 監査記録（postgres 権限で参照）。操作ごとに、その前後の範囲に新しく増えた行で照合する
pg "SELECT coalesce(json_agg(t ORDER BY log_id), '[]') FROM reset_audit_logs t;" > "$TMP_DIR/audit.json"
pg "SELECT coalesce(json_agg(token), '[]') FROM lab_mail_outbox;" > "$TMP_DIR/tokens.json"
python3 - "$TMP_DIR/audit.json" "$TMP_DIR/tokens.json" "$RUN" "$A1" "$A2" "$A3" "$A4" "$A5" "$A6" "$B1" "$B2" "$C1" "$C2" "$C3" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1])); toks = json.load(open(sys.argv[2])); run = sys.argv[3]
A1, A2, A3, A4, A5, A6, B1, B2, C1, C2, C3 = map(int, sys.argv[4:15])
def between(lo, hi, kind, prefix):
    return [r for r in rows if lo < r["log_id"] <= hi and r["event_kind"] == kind and r["decision"].startswith(prefix)]
def need(cond, msg):
    if not cond:
        sys.exit(f"FAIL[4]: {msg}")
req_ng = between(A1, A2, "request", "allowed")
req_sj = between(A4, A5, "request", "allowed")
need(len(req_ng) == 1, "the legitimate reset request was not audited as request/allowed")
need(len(between(A2, A3, "confirm", "allowed")) == 1, "the legitimate confirm was not audited as confirm/allowed")
need(len(between(A5, A6, "confirm", "denied")) == 3, "each foreign-token attempt must be audited as confirm/denied")
need(len(req_sj) == 1 and req_sj[0]["target_ref"] != req_ng[0]["target_ref"] and "unknown" not in (req_sj[0]["target_ref"], req_ng[0]["target_ref"]),
     "target_ref must identify the account each request was for")
need(any(r["decision"] == "denied_locked" for r in between(B1, B2, "confirm", "denied")), "lockout refusals were not audited")
need(len(between(C1, C2, "request", "denied")) == 1, "a request for an unknown account was not audited as denied")
need(len(between(C2, C3, "confirm", "denied")) == 1, "a confirm with missing parameters was not audited as denied")
raw = json.dumps(rows, ensure_ascii=False)
terms = ["山田 太郎", "佐藤 花子", "鈴木 一郎", "伊藤 美咲", "田中 誠", "@example.invalid", "sess_", run] + toks
leaked = [t if len(t) < 20 else t[:6] + "..." for t in terms if t and t in raw]
need(not leaked, f"PII/token/password leaked into audit log: {leaked}")
print(f"OK[4]: {len(rows)} audit rows; per-operation allowed/denied rows matched; no PII/token/password leakage.")
PY
echo "PASS[4]: reset invalidates existing sessions (incl. reset/login race); every reset event audited without PII/token."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
