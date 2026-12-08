# LingServer backup status

2026-12-08 (Asia/Taipei)

- Private repository initialized with Python ignore rules and additional runtime-secret exclusions.
- A server-local workspace SQLite backup was created (19 files).
- Source and database contents are not yet mirrored to this repository. The workspace read connector returned empty responses during export attempts.
- This is not a complete server backup. Live service files, gateway and supervisor configuration, OAuth state, API keys, and LingYi are not included in the GitHub repository.
- Before offsite transfer, inspect source for embedded secrets and encrypt sensitive backup data using an independently managed key. Test recovery before treating the backup as complete.
