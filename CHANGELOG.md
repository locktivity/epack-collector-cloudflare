# Changelog

## Unreleased

## v0.1.1

- Each release includes `epack-collector-cloudflare.manifest.json`, the output of `--describe`. It lists every field the collector can write, with its level, its topic and a link to Cloudflare's documentation.
- `docs/schema/levels.json` describes each level and the permission groups it needs. The manifest includes it.
- Every field in the schema has a topic, and every value has a kind. Fields that are not reviewed, such as IDs and timestamps, have the topic `context`. The nine fields that contain a name or an email address are marked as personal.
- The collector is built on epack v0.14.0.

## v0.1.0

- The first release. See [docs/overview.md](docs/overview.md) for what the collector reads and [docs/configuration.md](docs/configuration.md) for the token it needs.
