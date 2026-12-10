-- 教材用の架空データベース初期化（多層修正済み：solution ブランチ）
-- 実在の人物・企業・サービス・認証情報は一切含まない。

-- infra_priv層：アプリ接続ロールは非スーパーユーザー。権限は後段で最小限だけ付与する。
CREATE ROLE portal_app WITH LOGIN PASSWORD 'portal_app_local_only_pw';

CREATE TABLE portal_users (
    user_id INTEGER PRIMARY KEY,
    login_id TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '!'
);

INSERT INTO portal_users (user_id, login_id, email, display_name) VALUES
    (1, 'user-haruki',  'haruki@example.invalid',  '山田 太郎'),
    (2, 'user-nagisa',  'nagisa@example.invalid',  '佐藤 花子'),
    (3, 'user-kaoru',   'kaoru@example.invalid',   '鈴木 一郎'),
    (4, 'user-mimori',  'mimori@example.invalid',  '伊藤 美咲'),
    (5, 'user-subject', 'subject@example.invalid', '田中 誠');

CREATE TABLE reset_requests (
    request_id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES portal_users(user_id),
    token TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    attempt_count INTEGER NOT NULL DEFAULT 0
);

-- brute_force層：確認失敗の回数とロック期限をアカウント単位で持つ（再設定要求の行とは独立）。
CREATE TABLE reset_lockouts (
    user_id INTEGER PRIMARY KEY REFERENCES portal_users(user_id),
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ
);

CREATE TABLE user_sessions (
    session_id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES portal_users(user_id),
    session_token TEXT NOT NULL UNIQUE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE lab_mail_outbox (
    mail_id SERIAL PRIMARY KEY,
    to_email TEXT NOT NULL,
    token TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 教材独自の監査テーブル。CHECK 制約付き・追記専用（アプリには INSERT だけ許可）。
CREATE TABLE reset_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_ref TEXT,
    event_kind TEXT NOT NULL CHECK (event_kind IN ('request', 'confirm')),
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL
);

CREATE TABLE system_admin_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO system_admin_secrets (secret_key, secret_value) VALUES
    ('internal_signing_pepper', 'lab_dummy_internal_value_do_not_expose');

-- infra_priv層：最小権限。portal_app には下記だけを許可し、それ以外は既定どおり不許可。
GRANT SELECT ON portal_users TO portal_app;                -- 認証照合に必要（行ロック FOR UPDATE/SHARE は下の列 UPDATE 権で取れる）
GRANT UPDATE (password_hash) ON portal_users TO portal_app; -- 更新は password_hash 列だけ（email/login_id/DELETE は不可）
GRANT SELECT, INSERT, UPDATE ON reset_requests TO portal_app;
GRANT SELECT, INSERT, UPDATE ON user_sessions TO portal_app;
GRANT SELECT, INSERT, UPDATE ON reset_lockouts TO portal_app;
GRANT INSERT ON lab_mail_outbox TO portal_app;             -- 送付のみ（アプリは読まない）
GRANT INSERT ON reset_audit_logs TO portal_app;            -- 追記専用（SELECT/UPDATE/DELETE なし）
-- system_admin_secrets へはいかなる権限も付与しない（SELECT は 42501 で拒否される）。

GRANT USAGE ON SEQUENCE reset_requests_request_id_seq TO portal_app;
GRANT USAGE ON SEQUENCE user_sessions_session_id_seq TO portal_app;
GRANT USAGE ON SEQUENCE lab_mail_outbox_mail_id_seq TO portal_app;
GRANT USAGE ON SEQUENCE reset_audit_logs_log_id_seq TO portal_app;
