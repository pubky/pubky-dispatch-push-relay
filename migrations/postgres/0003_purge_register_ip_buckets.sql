-- Purge any legacy per-IP registration rate-limit buckets and forbid future persistence.
-- Per-IP registration throttling runs strictly in memory with a per-boot random HMAC key
-- so client IP hashes never enter PostgreSQL tables, WAL, or backups.

DELETE FROM rate_limit_buckets
WHERE scope = 'register_ip';

ALTER TABLE rate_limit_buckets
    ADD CONSTRAINT rate_limit_buckets_no_register_ip
    CHECK (scope <> 'register_ip');
