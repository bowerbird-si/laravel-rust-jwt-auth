# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

### Added

- JWT signing, verification, refresh, and revocation in a framework-free core and a Laravel adapter.
- A typed Laravel guard, authentication middleware, and console commands for symmetric secrets and asymmetric PEM keys.
- Issuer and audience checks, strict subject binding, and shared-cache revocation with zero-grace refresh protection.
- PHP conformance fixtures, security regressions, fuzz targets, and runnable documentation examples.
