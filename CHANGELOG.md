# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Repository hygiene and community files.
- CLI skeleton (`version` subcommand).
- Strict config loading and validation.
- Path resolver over `os.Root` (traversal, symlink, FIFO and device protection, hidden patterns).
- CI, CodeQL, Scorecard, dependency-review and Dependabot workflows.
- pre-commit hooks and gitleaks secret scanning.
