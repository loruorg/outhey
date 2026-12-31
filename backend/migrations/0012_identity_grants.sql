-- Applied at the end of every migration in this slice that creates a
-- credential-bearing table.
revoke all on session, mfa_challenge, user_mfa_factor, user_recovery_code,
              email_verification_token, password_reset_token, user_email_change,
              oidc_identity, oidc_login_flow, api_key
    from outhey_analytics_ro;

alter table session       set (autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.01);
alter table login_attempt set (autovacuum_vacuum_scale_factor = 0.05);
alter table login_lockout set (autovacuum_vacuum_scale_factor = 0.01, fillfactor = 80);
alter table api_key       set (fillfactor = 90);   -- last_used_at churns in place
