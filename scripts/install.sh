#!/usr/bin/env bash
#
# Installs, reconfigures or upgrades the A Chat Room report service on a fresh Debian or
# Ubuntu server (x86-64). Run it as root; run it again to change anything. docs/deploy.md
# explains each step and how to do the same by hand.
#
#   install.sh --domain report.example.org --version v1.2.3 --public-key <REPORT_PUBLIC_KEY>
#
# It prepares the host (no swap, no core dumps, a larger connection table, SSH with
# keys only, automatic security updates), installs Docker if it is missing, pins the
# release image by digest, writes the configuration to /etc/achatroom-report and starts
# the service. It refuses to start the service while DNS does not point at this server, so
# that Let's Encrypt is never asked for a certificate it cannot issue.
#
# This is the relay's install.sh (achatroom-server) with the report service's settings.
# The service runs on the host's network, not behind Docker's port publishing, so that
# it sees each sender's real address for the per-address limit; it keeps none of them.

set -euo pipefail

CONFIG_DIR=/etc/achatroom-report
ENV_FILE=$CONFIG_DIR/.env
COMPOSE_FILE=$CONFIG_DIR/compose.yaml
PUBLIC_DIR=$CONFIG_DIR/public  # the signed ban list, uploaded by the moderator
DATA_DIR=/var/lib/achatroom-report # sealed reports and the TLS certificate
SERVICE_UID=65532                  # the image's "nonroot" user
MONITOR_BIN=/usr/local/sbin/achatroom-report-monitor
MONITOR_UNIT=/etc/systemd/system/achatroom-report-monitor
LOG=/var/log/achatroom-report-install.log # what the package manager printed; nothing else
DEFAULT_IMAGE_REPO=ghcr.io/antekonjevic/achatroom-report

usage() {
	cat <<'EOF'
Usage: install.sh [options]

Required on the first run:
  --domain HOST          the service's public host name; DNS must already point here
  --version vX.Y.Z       the release to run (resolved to its image digest and pinned)
  --public-key KEY       the inbox public key that "inbox keygen" printed
                         (REPORT_PUBLIC_KEY=...); reports are sealed to it

Optional:
  --image REF            run exactly this image, REPO@sha256:..., instead of --version
  --image-repo REPO      where --version is pulled from
                         (default ghcr.io/antekonjevic/achatroom-report)
  --email ADDR           contact address given to Let's Encrypt
  --per-address N        reports accepted from one sender address an hour (default 10)

Monitoring (needs monitor.sh next to this script):
  --heartbeat-url URL    every 5 minutes, check this server and report to this
                         heartbeat URL (https://.../ping/<token>); see monitor.sh
  --moderation-url URL   a second heartbeat URL, failed when a report has waited
                         20 hours since the last pull (docs/moderation.md)
  --no-heartbeat         stop the checks and forget the URLs

Host:
  --reboot-time HH:MM    reboot at this time, in the server's time zone, after a
                         security update that needs it (default 04:00)
  --no-auto-reboot       never reboot automatically (--reboot-time turns it back on)
  --skip-dns-check       do not compare DNS with this server's addresses
                         (for servers behind NAT)

A later run keeps every setting it is not given, so an upgrade is:
  install.sh --version vX.Y.Z
EOF
}

say() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die() {
	printf '\nerror: %s\n' "$1" >&2
	shift
	for line in "$@"; do printf '       %s\n' "$line" >&2; done
	exit 1
}

# saved KEY prints the value a previous run stored, or nothing.
saved() {
	[ -f "$ENV_FILE" ] || return 0
	awk -v key="$1" 'index($0, key "=") == 1 && !found { print substr($0, length(key) + 2); found = 1 }' "$ENV_FILE"
}

# ---------------------------------------------------------------- arguments

parse_args() {
	DOMAIN="" VERSION="" IMAGE="" IMAGE_REPO="" EMAIL="" PUBLIC_KEY="" PER_ADDRESS=""
	REBOOT_TIME="" AUTO_REBOOT="" SKIP_DNS_CHECK=0
	HEARTBEAT_URL="" MODERATION_URL="" NO_HEARTBEAT=0

	while [ $# -gt 0 ]; do
		case "$1" in
		--domain | --version | --image | --image-repo | --email | --public-key | \
			--per-address | --reboot-time | --heartbeat-url | --moderation-url)
			[ $# -ge 2 ] || die "$1 needs a value"
			case "$1" in
			--domain) DOMAIN=$2 ;;
			--version) VERSION=$2 ;;
			--image) IMAGE=$2 ;;
			--image-repo) IMAGE_REPO=$2 ;;
			--email) EMAIL=$2 ;;
			--public-key) PUBLIC_KEY=${2#REPORT_PUBLIC_KEY=} ;;
			--per-address) PER_ADDRESS=$2 ;;
			--reboot-time) REBOOT_TIME=$2 ;;
			--heartbeat-url) HEARTBEAT_URL=$2 ;;
			--moderation-url) MODERATION_URL=$2 ;;
			esac
			shift 2
			;;
		--no-auto-reboot) AUTO_REBOOT=no && shift ;;
		--skip-dns-check) SKIP_DNS_CHECK=1 && shift ;;
		--no-heartbeat) NO_HEARTBEAT=1 && shift ;;
		-h | --help) usage && exit 0 ;;
		*) die "unknown option: $1" "Run install.sh --help for the options." ;;
		esac
	done
}

# Every value ends up in a file that Docker Compose reads, so each is held to the
# characters its kind can contain; nothing needs quoting or escaping afterwards.
matches() {
	case "$1" in *$'\n'*) return 1 ;; esac # grep reads line by line
	grep -Eq "$2" <<<"$1"
}

settle_config() {
	[ -z "$IMAGE" ] || [ -z "$VERSION" ] || die "give --version or --image, not both"
	[ -z "$REBOOT_TIME" ] || [ -z "$AUTO_REBOOT" ] || die "give --reboot-time or --no-auto-reboot, not both"
	[ -z "$REBOOT_TIME" ] || AUTO_REBOOT=yes
	[ "$NO_HEARTBEAT" = 0 ] || [ -z "$HEARTBEAT_URL$MODERATION_URL" ] ||
		die "give --heartbeat-url (or --moderation-url) or --no-heartbeat, not both"

	# What this run was not given comes from the previous run.
	DOMAIN=$(printf '%s' "${DOMAIN:-$(saved REPORT_DOMAIN)}" | tr '[:upper:]' '[:lower:]')
	EMAIL=${EMAIL:-$(saved REPORT_ACME_EMAIL)}
	PUBLIC_KEY=${PUBLIC_KEY:-$(saved REPORT_PUBLIC_KEY)}
	PER_ADDRESS=${PER_ADDRESS:-$(saved REPORT_PER_ADDRESS)}
	PER_ADDRESS=${PER_ADDRESS:-10}
	IMAGE_REPO=${IMAGE_REPO:-$(saved REPORT_IMAGE_REPO)}
	IMAGE_REPO=${IMAGE_REPO:-$DEFAULT_IMAGE_REPO}
	REBOOT_TIME=${REBOOT_TIME:-$(saved HOST_REBOOT_TIME)}
	REBOOT_TIME=${REBOOT_TIME:-04:00}
	AUTO_REBOOT=${AUTO_REBOOT:-$(saved HOST_AUTO_REBOOT)}
	AUTO_REBOOT=${AUTO_REBOOT:-yes}
	if [ "$NO_HEARTBEAT" = 0 ]; then
		HEARTBEAT_URL=${HEARTBEAT_URL:-$(saved HEARTBEAT_URL)}
		MODERATION_URL=${MODERATION_URL:-$(saved MODERATION_URL)}
	fi
	[ -n "$DOMAIN" ] || die "which host name? Give --domain report.example.org" \
		"Run install.sh --help for the options."
	matches "$DOMAIN" '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' ||
		die "--domain must be a host name such as report.example.org, got: $DOMAIN"
	[ -n "$PUBLIC_KEY" ] || die "which inbox key? Give --public-key with the value \"inbox keygen\" printed" \
		"(on your own machine: go run ./cmd/inbox keygen -out inbox.key; see docs/moderation.md)."
	matches "$PUBLIC_KEY" '^[A-Za-z0-9+/]{43}=$' ||
		die "--public-key must be the 44-character value \"inbox keygen\" printed, got: $PUBLIC_KEY"
	matches "$PER_ADDRESS" '^[1-9][0-9]{0,4}$' ||
		die "--per-address must be a whole number from 1, got: $PER_ADDRESS"

	# Which image: the one named, the digest already pinned for this release, or (with
	# IMAGE left empty) the digest that pin_image is about to resolve the release to.
	if [ -n "$IMAGE" ]; then
		matches "$IMAGE" '^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$' ||
			die "--image must be pinned by digest: REPO@sha256:<64 hex digits>, got: $IMAGE"
		IMAGE_REPO=${IMAGE%@*}
	elif [ -z "$VERSION" ]; then
		IMAGE=$(saved REPORT_IMAGE)
		VERSION=$(saved REPORT_VERSION)
		[ -n "$IMAGE" ] || die "which release? Give --version vX.Y.Z (or --image REPO@sha256:...)"
	elif [ "$VERSION" = "$(saved REPORT_VERSION)" ] && [ "$IMAGE_REPO" = "$(saved REPORT_IMAGE_REPO)" ]; then
		IMAGE=$(saved REPORT_IMAGE)
	fi

	[ -z "$VERSION" ] || matches "$VERSION" '^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$' ||
		die "--version must look like v1.2.3, got: $VERSION"
	matches "$IMAGE_REPO" '^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$' ||
		die "--image-repo must look like ghcr.io/owner/name, got: $IMAGE_REPO"
	[ -z "$EMAIL" ] || matches "$EMAIL" '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$' ||
		die "--email does not look like an address: $EMAIL"
	matches "$REBOOT_TIME" '^([01][0-9]|2[0-3]):[0-5][0-9]$' ||
		die "--reboot-time must be HH:MM (24-hour), got: $REBOOT_TIME"
	local url
	for url in "$HEARTBEAT_URL" "$MODERATION_URL"; do
		[ -z "$url" ] || matches "$url" '^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~-]+)+$' ||
			die "a heartbeat URL must be https://, such as https://status.example.org/ping/<token>; got: $url"
	done
	[ -z "$MODERATION_URL" ] || [ -n "$HEARTBEAT_URL" ] || die "--moderation-url needs --heartbeat-url too"
	MONITOR_SRC=$(dirname "${BASH_SOURCE[0]}")/monitor.sh
	[ -z "$HEARTBEAT_URL" ] || [ -f "$MONITOR_SRC" ] ||
		die "--heartbeat-url needs monitor.sh next to install.sh; download it from the same place."
}

# ---------------------------------------------------------------- the host

# os_release FIELD prints that field of /etc/os-release, or nothing.
os_release() {
	# shellcheck source=/dev/null
	(. /etc/os-release 2>/dev/null && printf '%s' "${!1:-}") || true
}

check_host() {
	[ "$(id -u)" = 0 ] || die "run this as root"
	[ "$(uname -m)" = x86_64 ] ||
		die "this server is $(uname -m); the report service image is built for x86-64 only"
	case " $(os_release ID) $(os_release ID_LIKE) " in
	*" debian "* | *" ubuntu "*) ;;
	*) die "this script supports Debian and Ubuntu; for other systems follow docs/deploy.md" ;;
	esac
	command -v systemctl >/dev/null || die "this script needs systemd"
}

apt_get() {
	DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -y -q "$@" </dev/null >>"$LOG" 2>&1 ||
		die "apt-get $1 failed; its output is in $LOG"
}

install_packages() {
	say "Installing packages"
	apt_get update
	apt_get install --no-install-recommends ca-certificates curl unattended-upgrades
	note "ca-certificates, curl, unattended-upgrades"
}

# Public addresses this server holds itself. A server behind NAT holds none.
own_addresses() {
	ip -o addr show scope global | awk '{ sub(/\/.*/, "", $4); print $4 }'
}

resolve() { # resolve 4|6 HOST: one address per line, IPv4-mapped answers left out
	getent "ahostsv$1" "$2" 2>/dev/null | awk '{ print $1 }' | grep -v '^::ffff:' | sort -u || true
}

# Let's Encrypt connects to the host name on port 443, and prefers IPv6 when the name
# has an AAAA record. Every address the name resolves to must therefore be this server.
check_dns() {
	if [ "$SKIP_DNS_CHECK" = 1 ]; then
		say "Skipping the DNS check, as asked"
		return
	fi
	say "Checking that $DOMAIN points at this server"
	if ! command -v ip >/dev/null || ! command -v getent >/dev/null; then
		die "the DNS check needs the 'ip' and 'getent' commands." \
			"Install iproute2, or pass --skip-dns-check once you have checked DNS yourself."
	fi
	local own addrs addr
	own=$(own_addresses)
	addrs=$(
		resolve 4 "$DOMAIN"
		resolve 6 "$DOMAIN"
	)
	[ -n "$addrs" ] || die "$DOMAIN does not resolve yet." \
		"Create an A record for it that points at this server, wait until" \
		"'getent hosts $DOMAIN' answers here, then run this again." \
		"Nothing on this server was changed."
	for addr in $addrs; do
		grep -qxF "$addr" <<<"$own" || die "$DOMAIN resolves to $addr, which is not this server." \
			"This server's addresses: $(printf '%s' "$own" | tr '\n' ' ')" \
			"Fix the DNS record (or remove a stale AAAA record), wait for the old one to" \
			"expire, then run this again. Nothing on this server was changed." \
			"Behind NAT, where the server does not hold its public address: --skip-dns-check."
		note "$addr"
	done
}

harden_host() {
	say "Turning swap off"
	# A report is in memory, unsealed, while it is checked and sealed: it must never be
	# paged to disk.
	swapoff -a 2>/dev/null || true
	if grep -Eq '^[^#].*[[:space:]]swap[[:space:]]' /etc/fstab 2>/dev/null; then
		sed -i -E '/^[^#].*[[:space:]]swap[[:space:]]/s/^/# disabled by achatroom-report install.sh: /' /etc/fstab
	fi
	[ -z "$(swapon --show --noheadings 2>/dev/null)" ] ||
		die "swap is still on (see 'swapon --show'); turn it off and run this again"
	note "no swap"

	say "Turning core dumps off"
	# Ubuntu's crash reporter resets core_pattern each time it starts.
	if systemctl cat apport.service >/dev/null 2>&1; then
		systemctl mask --now apport.service >/dev/null 2>&1 || true
	fi
	# 99-: after systemd-coredump's own 50-coredump.conf, where that is installed.
	cat >/etc/sysctl.d/99-achatroom-no-core.conf <<'EOF'
# Written by the A Chat Room report service's install.sh: no process leaves a core file.
kernel.core_pattern=|/bin/false
fs.suid_dumpable=0
EOF
	sysctl -q -p /etc/sysctl.d/99-achatroom-no-core.conf
	# root needs its own line: a line naming root wins over "*", and systemd's
	# 10-coredump-debian.conf gives root an unlimited hard limit.
	cat >/etc/security/limits.d/99-achatroom-no-core.conf <<'EOF'
# Written by the A Chat Room report service's install.sh.
*    hard core 0
root hard core 0
EOF

	say "Making room in the kernel's connection table"
	# With Docker installed, the kernel tracks every connection to this server, and drops
	# new ones while its table is full. It sizes the table by the server's memory: 7,680
	# connections on 1 GB. A closed connection keeps its place for 120 seconds, so 64
	# short connections a second fill that table and nobody reaches the service, however
	# healthy it is.
	install -d -m 0755 /etc/modules-load.d
	cat >/etc/modules-load.d/achatroom-conntrack.conf <<'EOF'
# Written by the A Chat Room report service's install.sh: connection tracking is loaded at boot
# before /etc/sysctl.d/99-achatroom-conntrack.conf is applied. Without this, those
# settings can be skipped, because they do not exist until the module is loaded.
nf_conntrack
EOF
	cat >/etc/sysctl.d/99-achatroom-conntrack.conf <<'EOF'
# Written by the A Chat Room report service's install.sh: room for 65,536 tracked connections
# (about 16 MB when full), and a closed connection leaves after 30 seconds, not 120.
net.netfilter.nf_conntrack_buckets=65536
net.netfilter.nf_conntrack_max=65536
net.netfilter.nf_conntrack_tcp_timeout_time_wait=30
EOF
	modprobe nf_conntrack >>"$LOG" 2>&1 ||
		die "could not load the kernel's connection tracking (modprobe nf_conntrack); see $LOG"
	sysctl -q -p /etc/sysctl.d/99-achatroom-conntrack.conf
	note "65,536 connections, and a closed one leaves after 30 seconds"

	say "Letting the service bind port 443"
	# The service runs on the host's network as an unprivileged user with every
	# capability dropped. On the relay, Docker's port publishing sets this inside the
	# container; on the host's network it has to be the host's setting. This server runs
	# nothing else, so no other unprivileged program is there to use it.
	cat >/etc/sysctl.d/99-achatroom-report-port.conf <<'EOF'
# Written by the A Chat Room report service's install.sh.
net.ipv4.ip_unprivileged_port_start=443
EOF
	sysctl -q -p /etc/sysctl.d/99-achatroom-report-port.conf
	note "unprivileged programs may bind ports from 443"

	say "Turning automatic security updates on"
	cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
	if [ "$AUTO_REBOOT" = yes ]; then
		cat >/etc/apt/apt.conf.d/52achatroom-reboot <<EOF
// Written by the A Chat Room report service's install.sh. A kernel update only takes
// effect after a reboot; stored reports stay, and the service starts again by itself.
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "$REBOOT_TIME";
EOF
		note "reboots, when an update needs one, at $REBOOT_TIME $(date +%Z)"
	else
		cat >/etc/apt/apt.conf.d/52achatroom-reboot <<'EOF'
// Written by the A Chat Room report service's install.sh.
Unattended-Upgrade::Automatic-Reboot "false";
EOF
		note "no automatic reboots: reboot by hand when /var/run/reboot-required appears"
	fi
}

# Prints the accounts that can log in over SSH with a password and have no key there.
password_only_accounts() {
	local user hash home root_login
	root_login=$(sshd -T 2>/dev/null | awk '$1 == "permitrootlogin" { print $2 }')
	while IFS=: read -r user hash _; do
		case "$hash" in "" | '!'* | '*'*) continue ;; esac # no password to log in with
		[ "$user" != root ] || [ "$root_login" = yes ] || continue
		home=$(getent passwd "$user" | cut -d: -f6)
		grep -Eqs '^[^#[:space:]]' "$home/.ssh/authorized_keys" || printf '%s\n' "$user"
	done </etc/shadow
}

close_ssh_passwords() {
	say "Turning SSH password logins off"
	local conf=/etc/ssh/sshd_config.d/10-achatroom-no-passwords.conf old="" accounts now
	if ! command -v sshd >/dev/null 2>&1; then
		note "no SSH server here"
		return
	fi
	# sshd refuses to check its settings without this folder, which is missing until the
	# first connection where systemd starts sshd on demand.
	install -d -m 0755 /run/sshd
	accounts=$(password_only_accounts | tr '\n' ' ')
	if [ -n "$accounts" ]; then
		note "left as it is: without a password, these accounts could not log in: $accounts"
		note "give them an SSH key (ssh-copy-id), then run this again"
		return
	fi
	# 10-: sshd keeps the first value it reads, and cloud images set theirs in 50-.
	install -d -m 0755 "${conf%/*}"
	[ ! -f "$conf" ] || old=$(<"$conf")
	cat >"$conf" <<'EOF'
# Written by the A Chat Room report service's install.sh: SSH takes keys only.
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
	chmod 0644 "$conf"
	if ! sshd -t >>"$LOG" 2>&1; then
		if [ -n "$old" ]; then printf '%s\n' "$old" >"$conf"; else rm -f "$conf"; fi
		note "left as it is: sshd does not accept the change; see $LOG"
		return
	fi
	systemctl try-reload-or-restart ssh >>"$LOG" 2>&1 || true
	now=$(sshd -T 2>/dev/null || true)
	if grep -qx 'passwordauthentication no' <<<"$now" && grep -qx 'kbdinteractiveauthentication no' <<<"$now"; then
		note "keys only; sessions that are open stay open"
	else
		note "still on, at least in part: a setting in /etc/ssh/sshd_config comes before" "$conf"
	fi
}

install_docker() {
	if docker compose version >/dev/null 2>&1; then
		say "Docker is installed ($(docker --version | sed 's/,.*//'))"
	else
		say "Installing Docker from Docker's package repository"
		local id codename
		id=$(os_release ID)
		codename=$(os_release VERSION_CODENAME)
		case "$id" in debian | ubuntu) ;; *)
			die "install Docker Engine and its compose plugin for this system, then run this again" ;;
		esac
		[ -n "$codename" ] || die "cannot tell this system's release name; install Docker by hand, then run this again"
		install -m 0755 -d /etc/apt/keyrings
		curl -fsSL "https://download.docker.com/linux/$id/gpg" -o /etc/apt/keyrings/docker.asc
		chmod a+r /etc/apt/keyrings/docker.asc
		printf 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
			"$id" "$codename" >/etc/apt/sources.list.d/docker.list
		apt_get update
		apt_get install --no-install-recommends docker-ce docker-ce-cli containerd.io docker-compose-plugin
		note "$(docker --version | sed 's/,.*//')"
	fi
	systemctl enable --now docker >>"$LOG" 2>&1 || true
	docker info >/dev/null 2>&1 ||
		die "Docker is installed but its service is not running." \
			"See 'systemctl status docker' and 'journalctl -u docker', then run this again."
}

# ---------------------------------------------------------------- the service

# A tag can be moved; a digest cannot. A release's tag is resolved once, here, and the
# server runs that digest until this script is given another release.
pin_image() {
	if [ -z "$IMAGE" ]; then
		say "Resolving $IMAGE_REPO:$VERSION to its digest"
		docker pull -q "$IMAGE_REPO:$VERSION" >/dev/null || die "could not pull $IMAGE_REPO:$VERSION." \
			"Check that the release exists and that its package is public on the registry" \
			"(or run 'docker login' for a private one), then run this again."
		IMAGE=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMAGE_REPO:$VERSION" |
			awk -v want="$IMAGE_REPO@sha256:" 'index($0, want) == 1 && !found { print; found = 1 }')
		[ -n "$IMAGE" ] || die "could not read the digest of $IMAGE_REPO:$VERSION"
	else
		say "Pulling the pinned image"
		docker pull -q "$IMAGE" >/dev/null || die "could not pull $IMAGE." \
			"Check that its package is public on the registry (or run 'docker login')."
	fi
	note "$IMAGE"
	note "compare the digest with the one published in the release's summary"
}

write_config() {
	say "Writing the configuration to $CONFIG_DIR"
	install -d -m 0755 "$CONFIG_DIR" "$PUBLIC_DIR"
	# The service runs as an unprivileged user with every capability dropped: it must
	# own its data folder. Nobody else may read it.
	install -d -m 0700 -o "$SERVICE_UID" -g "$SERVICE_UID" "$DATA_DIR"
	note "reports and the certificate in $DATA_DIR; the ban list goes in $PUBLIC_DIR/banlist.json"

	local tmp
	tmp=$(mktemp "$CONFIG_DIR/.env.XXXXXX")
	cat >"$tmp" <<EOF
# Written by install.sh; run it again to change anything (install.sh --help).
REPORT_IMAGE=$IMAGE
REPORT_IMAGE_REPO=$IMAGE_REPO
REPORT_VERSION=$VERSION
REPORT_DOMAIN=$DOMAIN
REPORT_ACME_EMAIL=$EMAIL
REPORT_PUBLIC_KEY=$PUBLIC_KEY
REPORT_PER_ADDRESS=$PER_ADDRESS
HOST_AUTO_REBOOT=$AUTO_REBOOT
HOST_REBOOT_TIME=$REBOOT_TIME
HEARTBEAT_URL=$HEARTBEAT_URL
MODERATION_URL=$MODERATION_URL
EOF
	chmod 0600 "$tmp"
	mv "$tmp" "$ENV_FILE"

	cat >"$COMPOSE_FILE" <<'EOF'
# Written by install.sh; the settings are in .env beside this file.
#   cd /etc/achatroom-report && docker compose ps        # is it running?
#   cd /etc/achatroom-report && docker compose logs -f   # a start line, then counters each hour
name: achatroom-report
services:
  report:
    image: ${REPORT_IMAGE:?}
    container_name: report
    restart: unless-stopped
    # The host's network, not Docker's port publishing: through Docker's proxy, every
    # IPv6 sender would arrive from one address and share one per-address limit.
    network_mode: host
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 512m
    memswap_limit: 512m # equal to mem_limit: the container gets no swap
    ulimits:
      core: 0 # a report is in memory, unsealed, before it is sealed
    logging:
      driver: local
      options:
        max-size: 10m
    volumes:
      - /var/lib/achatroom-report:/var/lib/achatroom-report # sealed reports, certificate
      - /etc/achatroom-report/public:/etc/achatroom-report/public:ro # the signed ban list
    environment:
      REPORT_DOMAIN: ${REPORT_DOMAIN:?}
      REPORT_ACME_EMAIL: ${REPORT_ACME_EMAIL:-}
      REPORT_PUBLIC_KEY: ${REPORT_PUBLIC_KEY:?}
      REPORT_PER_ADDRESS: ${REPORT_PER_ADDRESS:-10}
      REPORT_HEALTH_LISTEN: "127.0.0.1:8082" # this host only
      REPORT_BANLIST_FILE: /etc/achatroom-report/public/banlist.json
EOF
	chmod 0644 "$COMPOSE_FILE"
}

compose() { docker compose --project-directory "$CONFIG_DIR" -f "$COMPOSE_FILE" "$@"; }

show_logs() {
	printf '\nThe service'"'"'s last lines:\n' >&2
	compose logs --no-log-prefix --tail 20 report >&2 2>&1 || true
}

start_service() {
	say "Starting the report service"
	# Compose replaces the container only when its image or settings changed.
	compose up -d --remove-orphans

	for _ in $(seq 1 30); do
		if curl -fsS -m 2 http://127.0.0.1:8082/health >/dev/null 2>&1; then
			note "the report service is running"
			return
		fi
		sleep 1
	done
	show_logs
	die "the report service did not come up within 30 seconds; its output is above"
}

# The first connection makes the service fetch its certificate, which takes a few
# seconds. Phones arrive over IPv4 and IPv6, so each family the name resolves to is
# tried, and the answer must be the service's own.
verify_tls() {
	say "Waiting for the certificate from Let's Encrypt"
	local family err="" deadline=$((SECONDS + 120)) checked=0
	for family in 4 6; do
		[ -n "$(resolve "$family" "$DOMAIN")" ] || continue
		checked=1
		until err=$(curl -fsS "-$family" -m 15 --tlsv1.3 "https://$DOMAIN/v1" 2>&1) &&
			[ "$err" = "A Chat Room report service" ]; do
			if [ "$SECONDS" -ge "$deadline" ]; then
				show_logs
				die "no valid answer from https://$DOMAIN/v1 over IPv$family within two minutes." \
					"Last attempt: $err" \
					"The service keeps running and tries again on each new connection. Check that:" \
					"  - port 443 is open to the world in the provider's firewall;" \
					"  - no CAA record of the domain excludes letsencrypt.org" \
					"    (dig CAA <the domain and each parent domain>);" \
					"  - Let's Encrypt's limit of failed attempts was not reached (wait an hour)." \
					"Then run this again, or test with: curl -v https://$DOMAIN/v1"
			fi
			sleep 5
		done
		note "https://$DOMAIN/v1 answers over IPv$family with a valid certificate"
	done
	[ "$checked" = 1 ] || die "$DOMAIN does not resolve from this server, so its certificate was not checked." \
		"The service is running. Once DNS points at it, check with: curl -v https://$DOMAIN/v1"
}

# Checks this server every 5 minutes and reports to the heartbeat URL (monitor.sh).
setup_monitor() {
	if [ -z "$HEARTBEAT_URL" ]; then
		if [ -e "$MONITOR_UNIT.timer" ]; then
			say "Stopping the monitor"
			systemctl disable --now achatroom-report-monitor.timer >>"$LOG" 2>&1 || true
			rm -f "$MONITOR_UNIT.timer" "$MONITOR_UNIT.service" "$MONITOR_BIN"
			systemctl daemon-reload
			note "no checks are sent any more"
		fi
		return
	fi
	say "Setting up the monitor"
	install -m 0755 "$MONITOR_SRC" "$MONITOR_BIN"
	cat >"$MONITOR_UNIT.service" <<EOF
# Written by the A Chat Room report service's install.sh.
[Unit]
Description=A Chat Room report service: check this server and report to the heartbeat URL
After=docker.service

[Service]
Type=oneshot
ExecStart=$MONITOR_BIN
EOF
	cat >"$MONITOR_UNIT.timer" <<'EOF'
# Written by the A Chat Room report service's install.sh.
[Unit]
Description=A Chat Room report service: run the monitor every 5 minutes

[Timer]
OnBootSec=3min
OnUnitActiveSec=5min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
	systemctl daemon-reload
	systemctl enable achatroom-report-monitor.timer >>"$LOG" 2>&1
	systemctl restart achatroom-report-monitor.timer
	# The service writes its first counter line when it starts.
	sleep 5
	local result
	result=$("$MONITOR_BIN" 2>&1) || true
	note "first check: $result"
	note "it runs every 5 minutes; its output: journalctl -u achatroom-report-monitor"
}

summary() {
	local banlist="not uploaded yet"
	[ -f "$PUBLIC_DIR/banlist.json" ] && banlist="$PUBLIC_DIR/banlist.json"
	cat <<EOF

The report service is up.

  Reports    https://$DOMAIN/v1/report
  Ban list   https://$DOMAIN/v1/banlist ($banlist)
  Release    ${VERSION:-(pinned by digest)}
  Image      $IMAGE
  Limit      $PER_ADDRESS reports an hour from one sender address
  Monitor    $([ -n "$HEARTBEAT_URL" ] && printf 'every 5 minutes, to the heartbeat URL' || printf 'off; add it with --heartbeat-url')
  Settings   $CONFIG_DIR (.env, compose.yaml)
  Data       $DATA_DIR (sealed reports, deleted after 90 days; certificate)
  Output     cd $CONFIG_DIR && docker compose logs -f
  Upgrade    run this script again with --version vX.Y.Z (stored reports stay)

The app's build settings (its xcconfig files):

  ACR_REPORT_URL = https:/\$()/$DOMAIN/v1/report
  ACR_BANLIST_URL = https:/\$()/$DOMAIN/v1/banlist
  ACR_BANLIST_KEY = <what "banlist keygen" printed>

Still yours to do, outside this server: in the provider's firewall, open only
port 443 to the world and SSH to your own address. Upload the first signed ban list
(docs/moderation.md), even an empty one, so that /v1/banlist answers.
EOF
}

main() {
	parse_args "$@"
	check_host
	settle_config
	check_dns
	install_packages
	harden_host
	close_ssh_passwords
	install_docker
	pin_image
	write_config
	start_service
	verify_tls
	setup_monitor
	summary
}

# Everything above is read before anything runs, so a download cut short does nothing.
main "$@"
