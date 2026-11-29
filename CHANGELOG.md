# Changelog

All notable changes to this package are recorded here. It follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-11-29

### Changed

- The package is now published as `clavia-auth/authzen`, under the vendor every Clavia package uses.
  `clavia/authzen` is abandoned in its favour. The code is the same and so is its namespace,
  `Clavia\AuthZen`: replace the requirement and nothing else changes.

  ```bash
  composer remove clavia/authzen
  composer require clavia-auth/authzen
  ```

## [0.1.0] - 2026-11-28

### Added

- An AuthZEN 1.0 client on PSR-18 (`HttpAuthZenClient`) for any decision point: access evaluation,
  access evaluations with their three semantics, and subject, resource and action search with paging.
  Answers are read strictly, and anything but one is an exception, never a decision.
- Discovery of the decision point from `/.well-known/authzen-configuration` (`Discovery`), its
  identifier checked, kept in a PSR-16 cache for an hour; `Metadata::defaults()` for a decision point
  without metadata.
- An access token by the client credentials grant (`ClientCredentials`), cached through PSR-16 until
  shortly before it expires and renewed once on a `401`; static and no credentials.
- A PSR-15 middleware (`AuthZenMiddleware`) that maps a request to a subject (the token's `sub`, or
  `client_id` for an application), an action and a resource through resolvers the API supplies, lets
  through only `true`, and answers `403` on a denial and `503` when no decision can be had.
- Tests against the AuthZEN working group's recorded Todo interoperability scenario, against Clavia,
  and against a live interoperability decision point.

[Unreleased]: https://github.com/clavia-auth/authzen-php/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/clavia-auth/authzen-php/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/clavia-auth/authzen-php/releases/tag/v0.1.0
