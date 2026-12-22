-- 001_init down: drop everything created by the up migration.

DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS requests;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS orgs;
