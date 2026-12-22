-- Bundled production target; v2 is currently test-only.
\set target 1
SELECT set_config('stratum.schema_target', :'target', true);
