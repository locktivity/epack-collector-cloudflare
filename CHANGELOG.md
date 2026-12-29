# Changelog

## v0.1.3

- Each member's and each seat holder's name and email address are now written at the `audit` level, so that an access review can match them to people. They were written only at `internal` before. The token needs no new permission groups.
- The collector is built on epack v0.14.3.

## v0.1.2

- The collector is built on Go 1.27.5.
- The collector is built with Go 1.27.5, which fixes GO-2026-7038 in encoding/json and GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http.

## v0.1.1

- Each release includes `epack-collector-cloudflare.manifest.json`, the output of `--describe`. It lists every field the collector can write, with its level, its topic and a link to Cloudflare's documentation.
- `docs/schema/levels.json` describes each level and the permission groups it needs. The manifest includes it.
- Every field in the schema has a topic, and every value has a kind. Fields that are not reviewed, such as IDs and timestamps, have the topic `context`. The nine fields that contain a name or an email address are marked as personal.
- The collector is built on epack v0.14.0.

## v0.1.0

- The first release. See [docs/overview.md](docs/overview.md) for what the collector reads and [docs/configuration.md](docs/configuration.md) for the token it needs.
