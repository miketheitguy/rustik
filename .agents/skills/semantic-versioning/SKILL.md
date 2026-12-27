---
name: semantic-versioning
description: Choose and review SemVer 2.0.0 release versions using compatibility evidence, the declared public contract, and release history. Use when recommending a version bump, preparing a release or tag, or checking prerelease versions and build metadata.
---

# Semantic versioning

Help maintainers select a release version that describes compatibility. Use the
[Semantic Versioning 2.0.0 specification](https://semver.org/spec/v2.0.0.html)
as the normative source. Identify project conventions separately from SemVer.

## Establish the compatibility boundary

Inspect the repository's release instructions, manifests, lockfiles, tags,
release automation, and changes being released. Identify the independently
versioned package or product and its relevant previous release on the intended
release line. A manifest can lag published tags; the largest tag elsewhere in
the repository might belong to another product or maintenance branch.

Determine what consumers are promised: library APIs, CLI arguments and output,
configuration, network protocols, persisted formats, supported deployment or
upgrade behavior, or another explicitly documented contract. Check the actual
before/after behavior and migration requirements; commit titles alone are
insufficient evidence.

Keep product versions, wire/interface versions, schema versions, and installer
versions distinct. An internal protocol change between components shipped
together does not automatically break the product's public API. Conversely,
calling a contract private does not settle the issue if supported consumers or
mixed-version deployments are promised to work. State uncertainty and examine
callers, documentation, and compatibility tests before selecting the bump.

## Apply the specification

For a stable release, classify the complete change set:

| Effect on the declared public API | Required increment |
| --- | --- |
| Incompatible change | Major; reset minor and patch |
| Compatible functionality or a deprecation | Minor; reset patch |
| Only compatible bug fixes | Patch |

Choose the highest required increment. Substantial private improvements may
justify a minor release. Documentation, refactoring, dependency, and security
labels alone do not establish compatibility impact.

For `0.y.z`, the API is unstable; establish and disclose the project's policy
instead of presenting ecosystem-specific bump rules as SemVer requirements.

Use three nonnegative core integers without leading zeros. Prerelease and build
identifiers contain ASCII alphanumerics or hyphens, separated by dots. Empty
identifiers are invalid. Numeric prerelease identifiers cannot have leading
zeros; build identifiers can.

Prereleases precede the corresponding stable version. Compare core numbers and
numeric prerelease identifiers numerically; compare other prerelease identifiers
in ASCII order. Numeric identifiers precede nonnumeric ones. An equal prefix
with more identifiers has higher precedence. Ignore build metadata. A tag's
`v` prefix is not part of the semantic version.

Published version contents are immutable. Correct a faulty release through a
subsequent version; do not silently replace its tag or artifacts.

## Resolve release-policy differences

If local instructions say to always increment minor, but the changes require a
different SemVer increment, disclose that conflict. Give the SemVer result and
the local-policy result separately. Follow the user's explicit release choice
without describing a noncompliant choice as SemVer. Do not rewrite repository
policy or existing releases merely because this skill was selected.

Prerelease promotion can keep its core version: `2.3.0-rc.2` can become `2.3.0`.
Inspect the release contents and target line before choosing the next core;
do not mechanically increment an already planned prerelease target. Treat
package-manager range operators and platform packaging limits as separate rules;
consult their official documentation when they affect the requested work.

## Recommend or execute within scope

Report the baseline, proposed version, compatibility classification, and the
concrete changes that justify it. State any unresolved public-contract question
or local-policy exception. For an exact user-specified version, assess its
compatibility meaning instead of silently substituting another number.

When version edits are requested, use existing stamping/release tools and update
the package's coupled version records. Preserve locked dependency versions.
Check that the chosen tag is unused and that binaries and package metadata agree
where the project requires it. Run the checks appropriate to the changed files.
Honor existing commit/tag/publish authorization; a recommendation alone does not
authorize those actions. Distinguish a pushed tag from a completed release.

## Calibration examples

These examples assume a stable product baseline of `1.8.4`:

| Changes | Assessment |
| --- | --- |
| Fix incorrect behavior while preserving the public contract | `1.8.5` |
| Add an optional CLI flag without changing existing invocations | `1.9.0` |
| Mark a supported API deprecated while keeping it functional | `1.9.0` |
| Remove a supported configuration key | `2.0.0` |
| Remove an internal RPC operation between jointly shipped services | Version that RPC contract independently; inspect public deployment promises before choosing the product bump |

For precedence, `1.0.0-rc.2` precedes `1.0.0-rc.10`, which precedes `1.0.0`.
`1.0.0+build.01` and `1.0.0+build.02` have equal precedence.
