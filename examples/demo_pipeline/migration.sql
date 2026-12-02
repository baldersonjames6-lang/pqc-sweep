-- pqc-sweep migration: X-Wing (X25519 + ML-KEM-768) hybrid envelope widens ciphertext columns.
-- dialect: postgresql; envelope for a 320-byte plaintext = 1975 chars (RSA-2048 base64 ~344); VARCHAR(2048) chosen.
BEGIN;
-- PQC-001: main_pipeline.py:13 df['client_email'] -> crypto_utils.encrypt_pii(data_string) -> df['secure_email']
--   sink: main_pipeline.py:17 pandas.to_sql: df.to_sql('client_secure_vault', con=engine, if_exists='append')
DO $pqc$
DECLARE
    v_type text;
    v_len integer;
BEGIN
    SELECT data_type, character_maximum_length INTO v_type, v_len
    FROM information_schema.columns
    WHERE table_schema = current_schema()
      AND table_name = 'client_secure_vault'
      AND column_name = 'secure_email';
    IF NOT FOUND THEN
        RAISE WARNING 'pqc-sweep: % not found, nothing altered', 'client_secure_vault.secure_email';
    ELSIF v_type = 'text' OR (v_type = 'character varying' AND (v_len IS NULL OR v_len >= 2048)) THEN
        RAISE NOTICE 'pqc-sweep: % already holds % chars (%), skipped', 'client_secure_vault.secure_email', 2048, v_type;
    ELSIF v_type IN ('character varying', 'character') THEN
        ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);
        RAISE NOTICE 'pqc-sweep: % widened to VARCHAR(2048)', 'client_secure_vault.secure_email';
    ELSE
        RAISE EXCEPTION 'pqc-sweep: % is %, which needs a manual data migration', 'client_secure_vault.secure_email', v_type;
    END IF;
END
$pqc$;
COMMIT;
