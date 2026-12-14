# A Chat Room — safety services

The report service and the moderation tools for A Chat Room: how users report abuse, how
reports reach the moderator, and how a reported identity key is banned. They run
separately from the relay.

## How it fits with the relay

The app talks to two services. Neither one knows about the other.

| | Relay ([achatroom-server](https://github.com/antekonjevic/achatroom-server)) | Report service (this repository) |
|---|---|---|
| Host | achatroom-relay.interesting-projects.com | achatroom-report.interesting-projects.com, on its own server |
| Carries | encrypted rooms, Meets, push registrations | reports the user chose to send; the signed ban list |
| Keeps | everything in RAM, nothing on disk | sealed reports on disk for 90 days, which it cannot open; no addresses (a per-address count in RAM, keyed and discarded every hour) |
| App settings | `ACR_RELEASE_RELAY_URL` | `ACR_REPORT_URL`, `ACR_BANLIST_URL`, `ACR_BANLIST_KEY` |
| Installed with | `scripts/install.sh` and a published release image | the same: `scripts/install.sh` and a published release image (`docs/deploy.md`) |

They run on separate servers on purpose. The relay already holds port 443 on its own server,
and a fault or a break-in on one does not reach the other. The relay never sees a report,
and the report service never sees a room.

The private keys never go to either server. The inbox key opens reports and the ban-list
key signs the list. Both stay on the moderator's own machine (`docs/moderation.md`).

Until `ACR_REPORT_URL` is set, the app hides Report. Until both ban-list settings are set,
it does not fetch the ban list.

## Contents

| Path | What |
|---|---|
| `cmd/report/` | The report service. It takes reports from the app at `POST /v1/report`, seals each to the inbox key, deletes it after 90 days and serves the signed ban list at `GET /v1/banlist`. It limits reports per sender address without keeping any address, and logs no requests |
| `cmd/inbox/` | The moderator's report reader, run on their own machine: makes the inbox key and opens sealed reports |
| `cmd/banlist/` | The moderator's ban-list tool, run on their own machine: makes the signing key, signs and checks the list |
| `internal/reports/` | Report checks, sealed storage (libsodium sealed boxes), 90-day deletion, the per-address and service-wide limits, the HTTP handler |
| `internal/banlist/` | The ban-list file format: an Ed25519 signature over the exact payload bytes |
| `internal/keys/` | The two key files |
| `testdata/banlist-vector.json` | A signed list the app's tests check; `go test ./internal/banlist -update` rewrites it |
| `scripts/install.sh` | Sets up a fresh server and runs, reconfigures or upgrades the service on it |
| `scripts/monitor.sh` | Checks the server and the reports waiting every 5 minutes, and reports to a heartbeat monitor |
| `deploy/` | `compose.yaml` and `env.example`, for setting the server up by hand |
| `docs/deploy.md` | Setting up the server, the limits, checking a release image |
| `docs/moderation.md` | Handling reports and the ban list |
| `CONTRIBUTING.md` | How to propose a change |

```sh
go test -race ./...
go vet ./... && gofmt -l .
```

The app's tests check their own copy of `testdata/banlist-vector.json`, so a change to it
must also reach the app.

## Licence and visibility

AGPL-3.0 (`LICENSE`). This repository is public, so that what the report service keeps
can be checked the same way as the relay, and so that the release image and its signed
provenance can be published.
Releases are tagged `vX.Y.Z`; the Release workflow builds the image reproducibly and
publishes its digest. Security problems in any part of the project go through
achatroom-server's private vulnerability reporting (`SECURITY.md`).

Copyright © 2026 Ante Konjevic. "A Chat Room" is a trademark (`TRADEMARKS.md`).
