-- 教材用の初期化（データはすべて架空）。
-- main（脆弱性のある構成）と solution で、店舗・アカウント・連携先の認証情報の初期データは同じ。
-- solution では、連携先の認証情報の平文の初期データをアプリの起動時に暗号化する（app/main.py の encrypt_existing_rows）。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE lab_app WITH LOGIN PASSWORD 'lab_app_demo_pass' NOSUPERUSER;

CREATE TABLE lab_shops (
    shop_id   text PRIMARY KEY,
    shop_name text NOT NULL
);
INSERT INTO lab_shops (shop_id, shop_name) VALUES
    ('shop-a', 'サンプル雑貨店A'),
    ('shop-b', 'サンプル書店B');

-- 管理画面のアカウント。
--   demo-shop-a.example : メンバーIDが店舗のドメインと同じ文字列で、推測されやすいパスワード
--   retired-staff-01    : 退職したスタッフのアカウント（active = false。本来は使えないはずのもの）
CREATE TABLE lab_accounts (
    member_id     text PRIMARY KEY,
    shop_id       text NOT NULL REFERENCES lab_shops (shop_id),
    display_name  text NOT NULL,
    email         text NOT NULL,
    password_hash text NOT NULL,
    active        boolean NOT NULL DEFAULT true
);
INSERT INTO lab_accounts (member_id, shop_id, display_name, email, password_hash, active) VALUES
    ('demo-shop-a.example', 'shop-a', '山田 太郎', 'owner-a@example.com', crypt('password123', gen_salt('bf', 6)), true),
    ('owner-b', 'shop-b', '佐藤 花子', 'owner-b@example.com', crypt('Lab-Owner-B-Pass-2026', gen_salt('bf', 6)), true),
    ('retired-staff-01', 'shop-a', '鈴木 一郎', 'staff01@example.com', crypt('Retired-Staff-Pass-2026', gen_salt('bf', 6)), false);

CREATE TABLE lab_sessions (
    token      text PRIMARY KEY,
    member_id  text NOT NULL REFERENCES lab_accounts (member_id),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- 店舗が登録した外部サービス（モール・メール・FTP）の認証情報（架空）。
CREATE TABLE lab_shop_credentials (
    shop_id text NOT NULL REFERENCES lab_shops (shop_id),
    service text NOT NULL,
    secret  text NOT NULL,
    PRIMARY KEY (shop_id, service)
);
INSERT INTO lab_shop_credentials (shop_id, service, secret) VALUES
    ('shop-a', 'lab_mall_api', 'demo-mall-key-a01-7c41'),
    ('shop-a', 'lab_mail_smtp', 'demo-smtp-pass-a01-93d2'),
    ('shop-b', 'lab_mall_api', 'demo-mall-key-b01-5e18'),
    ('shop-b', 'lab_ftp', 'demo-ftp-pass-b01-2a6f');

-- mfa 層：ログイン確認コード（ハッシュで保存）と、模擬のメール送信箱。
CREATE TABLE lab_mfa_challenges (
    challenge_id text PRIMARY KEY,
    member_id    text NOT NULL REFERENCES lab_accounts (member_id),
    code_hash    text NOT NULL,
    expires_at   timestamptz NOT NULL,
    used         boolean NOT NULL DEFAULT false,
    attempts     integer NOT NULL DEFAULT 0
);
CREATE TABLE lab_mail_outbox (
    id         serial PRIMARY KEY,
    to_addr    text NOT NULL,
    subject    text NOT NULL,
    body       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_app;
