# LingServer backup status

2026-12-08 (Asia/Taipei)

## Verified backups

- Private GitHub repository `yunwu66/LingServer` contains all 17 selected source, documentation, dependency and test files from the development workspace (114001 bytes).
- Each file was read back from GitHub and matched the original workspace SHA-256. See [source-backup-manifest.json](source-backup-manifest.json).
- Source transfer used the isolated project runner because direct workspace_read responses were empty. The direct connector read problem is not repaired.
- Source was screened for common credential patterns; this is not a comprehensive secret audit. Runtime credentials, deployment archive and databases were not uploaded.
- The server-local SQLite backup of the original 19-file development workspace was created and passed the server's SHA-256 and SQLite integrity checks. Backup ID: `workspace-459aa352bab89ff66b998662e80bb49dce5b75ed9414361f501ef2affca0eafb.sqlite3`.

## Not included / outstanding

- Current deployed service binaries and exact live source, Caddy/Supervisor/Altare configuration, runtime OAuth state, API credentials, LingYi production files, and encrypted offsite database backup.
- The workspace source baseline is not a verified image of the live deployment. This repository alone cannot restore the full server.
- Full restore testing remains outstanding. The test suite invocation scoped only to tests/ failed because the isolated directory did not include ling_v2_ops; no runtime deployment was changed.
- For full disaster recovery, use an owner-authorized export of live configuration and service files, encrypt sensitive data before transfer with an independently managed recovery key, and validate restoration in an isolated target environment.
