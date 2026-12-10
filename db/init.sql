-- 教材用の架空データベース初期化（脆弱構成：main ブランチ）
-- 実在の人物・企業・サービス・認証情報は一切含まない。

-- 脆弱性(infra_priv層)：アプリ接続ロールが SUPERUSER（過大権限）
CREATE ROLE portal_app WITH SUPERUSER LOGIN PASSWORD 'portal_app_local_only_pw';

CREATE TABLE portal_users (
    user_id INTEGER PRIMARY KEY,
    login_id TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    -- パスワードは演習中に再設定フローで設定する。初期値は照合に一致しない番兵。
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

CREATE TABLE user_sessions (
    session_id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES portal_users(user_id),
    session_token TEXT NOT NULL UNIQUE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

-- 再設定の確認トークンの送付先（本人のメールボックスに相当）。
CREATE TABLE lab_mail_outbox (
    mail_id SERIAL PRIMARY KEY,
    to_email TEXT NOT NULL,
    token TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 教材独自の監査テーブル（main では一切記録しない）。
CREATE TABLE reset_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_ref TEXT,
    event_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL
);

-- 教材用の内部秘密表（infra_priv層：main では過大権限で参照できてしまう）。
CREATE TABLE system_admin_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO system_admin_secrets (secret_key, secret_value) VALUES
    ('internal_signing_pepper', 'lab_dummy_internal_value_do_not_expose');
