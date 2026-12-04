# epack-collector-cloudflare

An epack collector for a Cloudflare account, built with the [Component SDK](https://github.com/locktivity/epack).

It reads one account through Cloudflare's API with one API token: its members, dashboard SSO, account API tokens and audit-log events, its Zero Trust organization, Access applications and tunnels, each zone's TLS, DNSSEC and firewall settings, its Logpush jobs, bucket locks and notification policies, an inventory of what it holds, and what Cloudflare's scanners report. It writes a detailed artifact and an `evidencepack/access-posture@v1` file.

See [docs/](docs/) for setup and the output: [configuration](docs/configuration.md), [overview](docs/overview.md), [levels](docs/levels.md), [examples](docs/examples.md), and [coverage](docs/coverage.md).

## Layout

| Path | Contents |
|------|----------|
| `cmd/epack-collector-cloudflare/main.go` | The entrypoint, which runs the handler |
| `internal/collector/handler.go` | The collector's spec and handler |
| `internal/collector/collector.go` | The sign-in and the run's steps. Each part of the account is read in a file of its own beside it, such as `members.go` or `zones.go` |
| `internal/collector/posture.go` | The access-posture file, built from the detailed artifact |
| `internal/cloudflare/client.go` | The API client, with one named operation per call |
| `docs/schema/v1.0.0.json` | The artifact's JSON Schema, with the `x-epack` annotations the output checks read |
| `docs/schema/trace-map.json` | The trace map, which links each field to the calls and the code behind it |
| `docs/surface.yaml` | A verdict for every read operation of Cloudflare's API description that the collector does not call. `docs/coverage.md` and the overview's Not Collected section are rendered from it |
| `docs/coverage.md` | What the collector reads of Cloudflare's API and what it leaves out, rendered from `docs/surface.yaml` |
| `internal/collector/testdata/recordings/` | The recording of the test account that the test kit and the simulator replay |
| `internal/collector/testdata/simulator/` | The description of the test account that the simulator builds its accounts from |

## Development

```bash
# Build
go build -o epack-collector-cloudflare ./cmd/epack-collector-cloudflare

# Test capabilities
./epack-collector-cloudflare --capabilities

# Run locally (with epack SDK)
epack sdk run ./epack-collector-cloudflare

# Watch mode: auto-rebuild on file changes
epack sdk run --watch .
```

## Testing

```bash
make check
```

This runs what CI runs, from a fresh clone: lint, the repository's `scripts/check-*.sh`, the tests, the trace map check, the coverage check, govulncheck, and conformance. Every target runs against the epack version `go.mod` pins and under its `toolchain` line, so a newer local Go release changes nothing. `GOWORK=../go.work make test` runs the tests against a local epack checkout instead.

```bash
go test -race ./...
```

`internal/collector/collectortest_test.go` runs the collector against the sandbox's recording, `internal/collector/testdata/recordings/cloudflare.json`. The suite holds no API responses written by hand: its answers copy the recording. It makes each API call fail in turn, with errors such as a 403, a timeout, or a malformed body, and checks that each value the collector could not read is left out with a gap. It also checks the output against `docs/schema/v1.0.0.json` at every collection level, and checks that the token never reaches another host or any output. `replayed_test.go` replays the recording with one answer changed, for the states the sandbox does not hold, and the `cloudflaresim` tests run the collector against simulated accounts.

### Recording the sandbox

`internal/collector/record_test.go` runs the collector once against a sandbox, a Cloudflare account kept with known settings, and writes the responses to `internal/collector/testdata/recordings/cloudflare.json`, which the suite loads as a scenario. It reads the account's ID from `SANDBOX_CLOUDFLARE_ACCOUNT_ID` and the token from `CLOUDFLARE_API_TOKEN`:

```bash
SANDBOX_CLOUDFLARE_ACCOUNT_ID=your-account-id CLOUDFLARE_API_TOKEN=your-token make record
```

The recording names the account by the kit's fake ID. Before the run, the test reads the account's name, each zone's name, the Zero Trust organization's name and team name, and each seat holder's name with the same token, and replaces each wherever it appears, so a hostname keeps its labels and loses the zone. A one-word account name is replaced only where it is a whole value, since other names in the account can start with it. `recordScrubPatterns` in `recording_scrub_test.go` replace by their fields what could hold a secret or a person's details: client secrets, certificates and public keys, SCIM and webhook secrets, the ends of a token, tunnel credentials, the SSO verification code, URLs, first and last names, and a Logpush destination, which keeps only its scheme. Record also replaces emails, public IP addresses, and the token. It writes nothing while the token or the value of a `SANDBOX_` variable remains, and `TestRecordingsScrubbed` checks the committed recording again. The test logs how many answers the recording holds for each operation, by status.

Read a new recording for what these rules miss before committing it: IDs and hostnames Cloudflare generates, names of the account's resources, and free text. Add a pattern for each field that holds a person's details or names the account. The recording keeps Cloudflare's 32-character IDs for tokens, members, users, DNS records and audit-log entries: they are not credentials and resolve to nothing outside the account.

### Trace map

`docs/schema/trace-map.json` links each field of the artifact to the calls whose failure leaves it out or changes it, the source lines behind it, and the lines that record its gaps. The collector embeds it, and every pack carries it in the collector's build file. After a change to the code, rewrite it and commit the result:

```bash
make trace-map
```

CI fails when the committed map is stale, and so does `go test` when the suite finds a call or field the map lacks.

### Conformance

```bash
make conformance
```

This runs the conformance harness at the epack version `go.mod` pins, with `testdata/conformance.json` as the config and a canary value in each variable `CONFORMANCE_SECRETS` lists in the Makefile. Keep the config free of secrets. Conformance fails if any output prints a canary, and checks that a rejected token exits 3. `go test` fails when `CONFORMANCE_SECRETS` or `conformance-secrets` in `.github/workflows/ci.yaml` leaves out a credential the kit signs in with.

## CI

`.github/workflows/ci.yaml` calls epack's shared collector workflow, which runs the tests, lint, release builds, conformance, and govulncheck. On a pull request it also compares each scenario's output with the output of the latest release.

## Release

Tag a version to trigger the release workflow:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The workflow runs CI, builds binaries for linux and darwin on amd64 and arm64 with [SLSA Level 3](https://slsa.dev/spec/v1.0/levels#build-l3) provenance, and creates the GitHub release. When the repository variable `SANDBOX_RELEASE_CHECK` is `true`, the release starts as a draft, and `publish.yaml` publishes it once the sandbox check passes on the tag's commit. The repository variable `SANDBOX_STATUS_SENDER` names the account whose status counts.

## License

Apache 2.0. See [LICENSE](LICENSE).
