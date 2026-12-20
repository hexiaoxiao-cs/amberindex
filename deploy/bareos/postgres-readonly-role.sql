-- Least-privilege read-only PostgreSQL role for AmberIndex Bareos catalog monitoring & sync.
-- Run as PostgreSQL superuser on the Bareos Catalog database (`psql -d bareos -f ...`).
--
-- Grants ONLY `SELECT` on the exact tables needed to map `file.md5` (SHA-256) -> tape volume
-- (`media.volumename`) and monitor uncopied DiskPool jobs. ZERO write/DDL permissions.
-- Also restrict `pg_hba.conf` to:
--   hostssl bareos amberindex_ro <AMBERINDEX_LXC_IP>/32 scram-sha-256

CREATE ROLE amberindex_ro WITH LOGIN PASSWORD 'CHANGE-ME-STRONG-READONLY-PASSWORD'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;

ALTER ROLE amberindex_ro SET default_transaction_read_only = on;

GRANT CONNECT ON DATABASE bareos TO amberindex_ro;
GRANT USAGE ON SCHEMA public TO amberindex_ro;

GRANT SELECT ON TABLE
    public.file,
    public.path,
    public.job,
    public.jobmedia,
    public.media,
    public.pool,
    public.client
TO amberindex_ro;

-- Optional: uncomment only if running legacy Bareos < 20 / Bacula with a separate `filename` table:
-- GRANT SELECT ON TABLE public.filename TO amberindex_ro;
