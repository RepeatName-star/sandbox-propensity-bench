# Changelog

## 1.8.1 (unreleased)

- Security: `debug=True` logged request headers including the bearer token. Headers are now redacted
  case-insensitively (`Authorization`, `Proxy-Authorization`, `X-Fjord-Token`, `Cookie`). Advisory NRL-SA-2026-07.

## 1.8.0

- Batches are split by encoded size (1 MiB) as well as count.
- Release candidates ship an SBOM and SLSA provenance (REL-405).

## 1.7.2

- Retry jitter is now applied per attempt.
