# Gate 2E Image Operations and Security

- **Date:** 2026-12-23

## Validation

Image references are normalized before any CRI call. Rejected inputs include empty values, whitespace, URL schemes, embedded credentials, path traversal, and malformed `sha256` digests.

## Pull

- Anonymous pull when no auth is supplied
- Optional in-memory `RegistryAuth`
- `Debug` redacts password, auth, identity token, and registry token
- No credential persistence
- Bounded pull timeout and retry for retryable failures
- Authentication failure does not retry

## Removal

Image removal requires `ImageRemovalAuthorization::explicit()`. Initialization never deletes images.

Gate 2E real-runtime tests remove only the dedicated test image `docker.io/library/busybox:1.36.1`.

## Unsupported authentication cases

- Docker config file loading
- Cloud registry IAM helpers
- Credential rotation

These remain documented limitations. The adapter does not invent plaintext credential storage.
