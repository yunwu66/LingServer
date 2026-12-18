# Contributing

Thank you for helping improve LingServer.

## Development workflow

1. Work from the default development branch in an isolated environment.
2. Make a small, focused change and add a regression test for bug fixes.
3. From the repository root, run `python -m compileall -q ling_v2_ops services tests` and `python -m unittest discover -s tests -v` with Python 3.12.
4. For service-level changes, follow the additional setup in [services/README.md](services/README.md).
5. Explain the change, test results and remaining limitations in the pull request.

Do not submit runtime credentials, private hostnames, databases, logs or browser profiles. Do not use live accounts or production services for automated tests. Review [SECURITY.md](SECURITY.md) before reporting a vulnerability.

Third-party contributions and bundled dependencies must have compatible licensing and appropriate notices. Keep changelog entries factual; do not claim unverified deployment or performance results.
