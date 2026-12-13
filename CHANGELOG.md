# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-13

### Added
- Entropy-based strength score (0–4) with an offline crack-time estimate.
- Detection of common leaked passwords, including simple leetspeak.
- Detection of sequences and repeated characters.
- Hidden-input CLI with `--json` and `--stdin` options.
- Unit tests and GitHub Actions CI (Python 3.10–3.13).
