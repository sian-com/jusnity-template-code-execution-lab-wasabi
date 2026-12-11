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
--   （演習・検証用の初期データ。3件のレコード・初期パスワード・初期 active 状態は変更・削除せず維持する）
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

-- token 列には生のトークンではなく SHA-256 ハッシュを格納する。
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
    created_at   timestamptz NOT NULL DEFAULT now(),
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

-- inventory 層：アカウントを非稼働化したら既存セッションと未消費の確認コードを失効させる
-- （あとで再稼働しても、停止前に発行された旧セッションは復活しない）。
CREATE OR REPLACE FUNCTION revoke_sessions_on_deactivate() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    IF OLD.active AND NOT NEW.active THEN
        DELETE FROM lab_sessions WHERE member_id = NEW.member_id;
        UPDATE lab_mfa_challenges SET used = true WHERE member_id = NEW.member_id AND NOT used;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_revoke_sessions_on_deactivate
    AFTER UPDATE OF active ON lab_accounts
    FOR EACH ROW
    EXECUTE FUNCTION revoke_sessions_on_deactivate();

-- 最小権限：アプリ用ロール lab_app には必要なテーブル・操作だけを付与する。
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON TABLE lab_shops, lab_accounts TO lab_app;
GRANT SELECT, INSERT ON TABLE lab_sessions TO lab_app;
GRANT SELECT, INSERT, UPDATE ON TABLE lab_shop_credentials, lab_mfa_challenges TO lab_app;
GRANT INSERT ON TABLE lab_mail_outbox TO lab_app;
GRANT USAGE, SELECT ON SEQUENCE lab_mail_outbox_id_seq TO lab_app;
