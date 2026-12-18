# Security policy

This development snapshot contains privileged automation features, including shell execution, service administration and remote desktop tools. It is not independently audited.

## Reporting

If the repository has GitHub private vulnerability reporting enabled, use that channel. Otherwise contact the maintainer privately before disclosing exploitable details. Do not post live tokens, cookies, logs or private deployment addresses in public issues.

## Deployment precautions

Use a non-root service identity, dedicated OAuth clients with minimum scopes, resource-specific tokens, TLS, and isolation for untrusted jobs. Review local trust policies. Keep runtime secrets and application state outside the repository. Use a disposable environment to verify configuration and tests before exposing any service.

This snapshot contains example service configuration, not a complete machine image. Do not connect it to a production database or restore it over a running installation.

Before public release, scan the entire history of the repository being published, including all branches and tags. Sanitizing one branch's current tree does not sanitize its ancestors or other branches. If publishing an exported snapshot, initialize a fresh repository without the original .git directory.
