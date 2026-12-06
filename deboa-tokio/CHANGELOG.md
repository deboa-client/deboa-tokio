# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0](https://github.com/deboa-client/deboa-tokio/compare/v0.1.6...v0.2.0) - 2026-12-06

### Other

- *(deps)* removed ring as crypto provider

## [0.1.6](https://github.com/deboa-client/deboa-tokio/compare/v0.1.5...v0.1.6) - 2026-12-06

### Fixed

- make sure feature gated code doesn't break builds

## [0.1.5](https://github.com/deboa-client/deboa-tokio/compare/v0.1.4...v0.1.5) - 2026-12-06

### Added

- added initial response decompression support

### Other

- bump deboa to 0.1.7
- fix decompression under HTTP 2 and 3
- updated get tests
- have all dependencies listed on workspace level Cargo.toml
- enable post-quantum support cryptography on rustls
- clippy fixes
