-- Run as the owner against the just-started dedicated cluster before setup.
-- Require the exact active values and source, not merely a generated file.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
SET LOCAL stratum.compact_profile_path TO :'compact_profile_path';
DO $verify$
DECLARE expected record;
BEGIN
  IF EXISTS(SELECT FROM pg_file_settings WHERE error IS NOT NULL) THEN
    RAISE EXCEPTION 'PostgreSQL configuration contains errors';
  END IF;
  FOR expected IN SELECT * FROM (VALUES
    ('shared_buffers','4096','8kB'), ('max_connections','20',NULL),
    ('work_mem','2048','kB'), ('maintenance_work_mem','32768','kB')
  ) AS cfg(name,setting,unit) LOOP
    IF NOT EXISTS(SELECT FROM pg_settings s WHERE s.name=expected.name
      AND s.setting=expected.setting AND s.unit IS NOT DISTINCT FROM expected.unit
      AND s.sourcefile=current_setting('stratum.compact_profile_path') AND NOT s.pending_restart) THEN
      RAISE EXCEPTION 'compact profile setting/source mismatch: %',expected.name;
    END IF;
  END LOOP;
  IF EXISTS(SELECT FROM pg_settings WHERE name IN('fsync','synchronous_commit','full_page_writes','autovacuum') AND setting<>'on')
     OR current_setting('listen_addresses')<>'' THEN
    RAISE EXCEPTION 'compact profile requires existing durability, autovacuum and local socket only';
  END IF;
END
$verify$;
COMMIT;
