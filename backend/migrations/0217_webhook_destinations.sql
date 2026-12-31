-- Incoming webhook URLs can grant write access to a remote account.
-- Keep only the origin in the URL column that the workspace can read.
alter table webhook
    add column destination_ciphertext bytea,
    add column destination_nonce bytea,
    add column destination_key_id text,
    add constraint webhook_destination_shape check (
        (destination_ciphertext is null) = (destination_nonce is null)
        and (destination_ciphertext is null) = (destination_key_id is null)
    );
