# Changelog

## Unreleased

### Security
- Expand L2 log redaction to cover quoted credential fields, common session cookies and Basic authorization.
- Discard the leading partial line when a byte-limited log tail begins in the middle of a line.

### Maintenance
- Add regression cases for redaction and truncated logs.
- Add lightweight continuous integration for Python syntax and standard-library L2/L3 tests.
- Document the contribution and test workflow.

## Initial development preview

- Publish the sanitized development snapshot of LingServer, LingHub, LingBili, LingDesktop and LingTranslate.
- Keep deployment credentials, runtime state, production backup trees and the unverified prebuilt noVNC bundle out of the snapshot.

The preview has no claim of production equivalence or independent security certification.
