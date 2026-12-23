# Running the report service

The report service takes reports from the app, seals each one to the moderator's inbox
key, keeps it for 90 days, and serves the signed ban list. It cannot read the reports it
stores: only the inbox key on the moderator's own machine can (docs/moderation.md). It
keeps no IP addresses and logs only counters.

`scripts/install.sh` sets up a fresh server and starts the service. The sections after
"Install" explain what it does, for anyone who wants to check it or do it by hand.

## Before you start

The project's own service uses the host name **achatroom-report.interesting-projects.com**.
The commands below use that name; use your own if you run a copy.

- **A server of its own.** The relay already holds port 443 on its server
  (achatroom-relay.interesting-projects.com), and keeping the two apart means a fault or
  a break-in on one does not reach the other. One vCPU and 2 GB of RAM are enough. It
  must be x86-64 and run Debian or Ubuntu.
- **A DNS record.** An A record for the host name that points at the server, and an
  AAAA record for IPv6. Create it first: the script refuses to start while the
  name resolves anywhere else, so that Let's Encrypt is never asked for a certificate it
  cannot issue. If the domain has CAA records, they must allow `letsencrypt.org`.
- **A firewall at the provider.** Only 443 open to the world; SSH from your own address
  only.
- **The inbox key.** On your own machine, run `inbox keygen` (docs/moderation.md). It
  prints `REPORT_PUBLIC_KEY=...`, which the script needs. The private half never leaves
  your machine.

Do not put a proxy, load balancer or CDN in front of the service: it would see the
senders' addresses and could log them. The service terminates TLS itself (Let's Encrypt
over TLS-ALPN-01 on port 443, so port 80 stays closed).

## Install

As root on the server, with the release you want to run:

```sh
curl -fsSLO https://raw.githubusercontent.com/antekonjevic/achatroom-safety/vX.Y.Z/scripts/install.sh
bash install.sh --domain achatroom-report.interesting-projects.com --version vX.Y.Z \
  --public-key '<the value after REPORT_PUBLIC_KEY=>'
```

The script, in order:

1. checks that the host name resolves to this server, and changes nothing if it does not;
2. turns swap and core dumps off, makes room in the kernel's connection table ("The
   connection table" below), lets unprivileged programs bind port 443, and turns
   automatic security updates on, with a reboot at 04:00 server time when an update
   needs one (`--reboot-time`, `--no-auto-reboot`), and turns SSH password logins off
   ("SSH logins" below);
3. installs Docker from Docker's package repository, if it is missing;
4. resolves the release tag to its image digest, prints it, and pins it: compare it with
   the digest in the release's summary;
5. writes `/etc/achatroom-report/.env` and `/etc/achatroom-report/compose.yaml` and
   starts the service;
6. waits until `https://<host name>/v1` answers with a valid certificate;
7. prints the three settings the app needs.

Then upload the first signed ban list, even an empty one, so that `/v1/banlist` answers
(docs/moderation.md, "The ban list").

Run the script again to change anything; it keeps every setting it is not given.

```sh
bash install.sh --version vX.Y.Z      # upgrade (stored reports stay)
bash install.sh --help                # every option
```

The image must be public on the registry: after the first release, open the
`achatroom-report` package in GitHub (your profile, Packages, Package settings) and set
its visibility to public.

### Day to day

```sh
cd /etc/achatroom-report
docker compose ps          # is it running?
docker compose logs -f     # a start line, then one line of counters an hour
curl -s 127.0.0.1:8082/health
curl -s https://achatroom-report.interesting-projects.com/v1   # A Chat Room report service
```

The hourly line reads:

```
reports_accepted=… refused=… sender_limited=… rate_limited=… store_full=… deleted_after_90_days=… banlist_served=… stored=… stored_bytes=…
```

The first seven are totals since the service started; `stored` and `stored_bytes` are
what the store holds now. `sender_limited`, `rate_limited` or `store_full` above zero
means reports were refused: see "Limits" below. Nothing else is logged. The HTTP server's
own error log, which would name client addresses, is discarded.

### Monitoring

`scripts/monitor.sh` checks the server every 5 minutes and reports to a heartbeat
monitor (the project uses Flatline): a GET of the ping URL when all is well, a POST to
the URL followed by `/fail`, with a one-line reason, when it is not. The monitor raises
the alarm when the pings fail or stop. Two URLs:

- **`--heartbeat-url`**, the server. It checks:
  - the container is running and `/health` answers `ok`;
  - a counter line in the last 70 minutes, with no error about the store;
  - the store is under 80 % of its limits;
  - in the last hour, no report was refused for the whole service or for a full store,
    and fewer than 20 were refused for one sender;
  - the kernel's connection table is under 80 % of its size;
  - disks are under 80 %, and no security update has waited more than 26 hours for its
    reboot.
- **`--moderation-url`**, optional: reports waiting. It fails when a report has waited 20
  hours since your last pull, so that you hear before Apple's 24 hours are up. Each pull
  starts by touching `/var/lib/achatroom-report/pulled` (docs/moderation.md).

The reasons it sends are built from the counters, the number and age of report files and
the host's state: never an address, a key or a report's content. Download it next to
`install.sh`, then:

```sh
curl -fsSLO https://raw.githubusercontent.com/antekonjevic/achatroom-safety/main/scripts/monitor.sh
bash install.sh --heartbeat-url https://<flatline>/ping/<token> \
  --moderation-url https://<flatline>/ping/<token>
```

It is installed as `/usr/local/sbin/achatroom-report-monitor` with the systemd timer
`achatroom-report-monitor.timer`. `achatroom-report-monitor --check` prints what it would
report without sending it; `journalctl -u achatroom-report-monitor` shows each run;
`--no-heartbeat` removes it.

### The connection table

With Docker installed, the kernel tracks every connection to the server, and drops new
ones while its table is full. The service sees none of this: it stays healthy, `/health`
answers `ok`, and nobody can connect. The kernel sizes the table by the server's memory,
7,680 connections on 1 GB, and a closed connection keeps its place for 120 seconds, so
about 64 short connections a second are enough to fill it.

The script sets the table to 65,536 connections, which uses about 16 MB when full, and
lets a closed connection leave after 30 seconds. It also has the connection-tracking
module loaded at boot, before the settings are applied; otherwise a restart can skip
them. To check, also after a reboot:

```sh
sysctl net.netfilter.nf_conntrack_max      # 65536
journalctl -k | grep 'table full'          # each time the kernel dropped connections
```

To undo it, delete `/etc/modules-load.d/achatroom-conntrack.conf` and
`/etc/sysctl.d/99-achatroom-conntrack.conf`, then reboot.

### SSH logins

The script turns password logins over SSH off, so that only keys are accepted; sessions
that are open stay open. If an account has a password and no key, it changes nothing and
names the account, because that account could no longer log in. To allow passwords again,
delete `/etc/ssh/sshd_config.d/10-achatroom-no-passwords.conf` and run
`systemctl reload ssh`; the next run of the script turns them off again.

## Limits

| Limit | Default | When it is reached |
|---|---|---|
| Reports from one sender address | 10 an hour (`--per-address`) | That sender gets 429 for the rest of the hour |
| Reports for the whole service | 30 a minute, bursts of 60 | Everyone gets 429 for a minute |
| One report | 1 MB | 413 |
| The store | 20,000 reports or 8 GB | Everyone gets 503 until reports are deleted |
| Connections at once | 1,000 | New ones wait until one closes |

The app tells the reporter to try again whenever a report is refused.

**How the per-address limit keeps no address.** A sender's address is reduced to its
network (the IPv4 address, or the /64 of an IPv6 address) and replaced by an HMAC under a
random key. Counts are kept in memory only. Every hour the key and all the counts are
thrown away together, so a count can never be tied back to an address. Nothing about it
is written to disk or to the log. The privacy policy says this.

For the service to see each sender's real address, it runs on the host's network
(`network_mode: host`), not behind Docker's port publishing. With port publishing,
IPv6 senders can arrive through Docker's proxy, all from one address, and would share a
single limit.

## What is on the server

- `/var/lib/achatroom-report/reports/`: sealed reports, one file each, named after the
  day they arrived. The file's times are set to that day too, so a copy does not show
  the hour (the server's own inode change time still does). They are deleted
  automatically 90 days later and are not backed up, on purpose.
- `/var/lib/achatroom-report/hold/`: reports under legal hold, moved there by hand
  (docs/moderation.md). The service never deletes or reads them.
- `/var/lib/achatroom-report/certs/`: the service's own TLS certificate.
- `/etc/achatroom-report/public/banlist.json`: the signed ban list, uploaded by the
  moderator.
- `/var/lib/achatroom-report/pulled`: an empty file the moderator touches at each pull;
  the monitor counts reports that arrived after it.
- `/etc/achatroom-report/.env`: the settings, including the inbox public key and the
  heartbeat URLs. The public key cannot open reports; the URLs carry secret tokens, so
  the file is readable by root only.

## By hand

What the script does to the host, as root:

```sh
# No swap: a report is in memory, unsealed, while it is checked and sealed.
swapoff -a && sed -i '/\sswap\s/d' /etc/fstab

# No core dumps from any process. (On Ubuntu also: systemctl mask --now apport.service,
# which otherwise resets core_pattern.)
printf 'kernel.core_pattern=|/bin/false\nfs.suid_dumpable=0\n' > /etc/sysctl.d/99-achatroom-no-core.conf
printf '*    hard core 0\nroot hard core 0\n' > /etc/security/limits.d/99-achatroom-no-core.conf

# The service binds 443 on the host's network as an unprivileged user.
echo 'net.ipv4.ip_unprivileged_port_start=443' > /etc/sysctl.d/99-achatroom-report-port.conf

# Room in the kernel's connection table ("The connection table" above). The first file
# loads the module at boot, before the settings in the second are applied.
echo nf_conntrack > /etc/modules-load.d/achatroom-conntrack.conf
printf 'net.netfilter.nf_conntrack_buckets=65536\nnet.netfilter.nf_conntrack_max=65536\nnet.netfilter.nf_conntrack_tcp_timeout_time_wait=30\n' > /etc/sysctl.d/99-achatroom-conntrack.conf
modprobe nf_conntrack && sysctl --system

# SSH with keys only. First check that you can log in with a key.
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/10-achatroom-no-passwords.conf
sshd -t && systemctl reload ssh

# Security updates every day, a reboot at 04:00 when one needs it.
apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unattended-upgrades
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
printf 'Unattended-Upgrade::Automatic-Reboot "true";\nUnattended-Upgrade::Automatic-Reboot-Time "04:00";\n' > /etc/apt/apt.conf.d/52achatroom-reboot

# Docker, then the folders.
curl -fsSL https://get.docker.com | sh
install -d -m 0755 /etc/achatroom-report /etc/achatroom-report/public
install -d -m 0700 -o 65532 -g 65532 /var/lib/achatroom-report
```

Then copy `deploy/compose.yaml` and `deploy/env.example` (as `.env`, mode 0600) to
`/etc/achatroom-report`, fill in `.env`, and run `docker compose up -d` there.

## Check that the image is the published source

Each release's summary lists the image digest and the `SOURCE_DATE_EPOCH` it was built
with. To rebuild it yourself:

```sh
git clone https://github.com/antekonjevic/achatroom-safety && cd achatroom-safety
git checkout vX.Y.Z
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) docker buildx build --no-cache \
  --platform linux/amd64 --provenance=false --build-arg VERSION=vX.Y.Z \
  --output type=oci,dest=report.tar,rewrite-timestamp=true .
tar -xOf report.tar index.json | jq -r '.manifests[0].digest'
```

The digest printed must equal the published one. The release also carries a signed
build-provenance attestation, listed on the repository's Attestations page.

## The app's settings

The app is built with three settings that point at the service, written in its xcconfig
files as:

```
ACR_REPORT_URL = https:/$()/achatroom-report.interesting-projects.com/v1/report
ACR_BANLIST_URL = https:/$()/achatroom-report.interesting-projects.com/v1/banlist
ACR_BANLIST_KEY = <printed by "banlist keygen">
```

(`/$()/` keeps xcconfig from reading `//` as a comment.) Report appears in the app once
`ACR_REPORT_URL` is set; the ban list is fetched once both ban-list settings are set.

## Development

```sh
go run ./cmd/inbox keygen -out /tmp/inbox.key        # prints REPORT_PUBLIC_KEY
REPORT_DEV_LISTEN=127.0.0.1:8090 REPORT_DATA_DIR=/tmp/report REPORT_PUBLIC_KEY=... go run ./cmd/report
go test -race ./...
```
