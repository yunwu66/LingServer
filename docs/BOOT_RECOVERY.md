# ai1 boot recovery (2026-12-10)

The production supervisor configuration is `/opt/lingserver-v2/app/supervisord.conf`, not `/etc/supervisor/supervisord.conf`. Starting the OS-default supervisor may return an empty program list and does not recover the MCP gateway.

## Manual recovery on the existing server

```sh
supervisord -c /opt/lingserver-v2/app/supervisord.conf
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf status
```

First check status with the explicit config; if the production supervisor is already responding, do not launch a second instance. Do not remove socket files manually. On Dec 10, starting this configuration recovered authenticated LingServer, LingBili and LingDesktop MCP calls. LingHub and translation were not independently verified.

## Proposed persistent boot entry

If Altare supports a foreground startup command for this sandbox, configure the following **only after verifying the platform's startup semantics and existing initialization hooks**:

```sh
exec supervisord -n -c /opt/lingserver-v2/app/supervisord.conf
```

Do not replace an existing platform initialization script blindly. If the platform supports an additional post-boot hook instead, use the guarded helper in `scripts/start-production.sh`. These proposals have not been deployed or tested across a reboot.

Verify all configured programs, tunnel, OAuth metadata, authenticated MCPs, LingHub and translation. Desktop MCP is separate from the graphical session; fixed graphical startup and persistence of the idle setting remain follow-up items.

## Backups and images

Git tracks source and configuration backups; it is not a complete machine image. Keep runtime OAuth state, secrets, credentials, browser profiles and databases out of Git. Treat any machine image as sensitive and keep it private. Verify an isolated restore before replacing the current instance. The source backup manifest predates subsequent changes; do not assume it is identical to live production.
