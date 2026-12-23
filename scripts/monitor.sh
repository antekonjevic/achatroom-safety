#!/usr/bin/env bash
#
# Checks this report server and reports the result to a heartbeat monitor. install.sh
# --heartbeat-url installs it with a systemd timer that runs it every 5 minutes.
#
#   monitor.sh           check, then ping the heartbeat URLs (or their /fail with the reason)
#   monitor.sh --check   check and print the results; ping nothing
#
# The URLs come from /etc/achatroom-report/.env: HEARTBEAT_URL for the server, and
# MODERATION_URL (optional) for reports waiting to be read. A success is a GET of the
# URL; a failure is a POST to the URL followed by /fail, whose plain-text body is one
# line naming what failed. The line is built from the service's aggregate counters, the
# number and age of report files and the host's own state: never an address, a key or
# a report's content. If the server dies, the pings stop, and the monitor raises the
# alarm for that itself.
#
# The server (HEARTBEAT_URL):
#   - the service's container is running and its local /health answers "ok";
#   - the service wrote its counter line in the last 70 minutes (it writes one an hour)
#     and no error about its store;
#   - the store is under 80 % of 20,000 reports and of 8 GB;
#   - between its last two counter lines, no report was refused for the whole service
#     (rate_limited) or for a full store (store_full), and fewer than 20 were refused
#     for one sender (sender_limited; more is a flood);
#   - the kernel's connection table is under 80 % full (when it is full, new
#     connections are dropped before they reach the service);
#   - each disk is under 80 % full;
#   - no security update has been waiting more than 26 hours for its reboot.
#
# Reports waiting (MODERATION_URL): no report has waited 20 hours since the moderator
# last pulled the reports. The moderator marks each pull by touching the file
# /var/lib/achatroom-report/pulled just before it (docs/moderation.md). A report's file
# carries only the day as its modification time, so its arrival is read from the
# inode's change time, which the service cannot set.

set -uo pipefail

ENV_FILE=${MONITOR_ENV_FILE:-/etc/achatroom-report/.env}
CONTAINER=${MONITOR_CONTAINER:-report}
HEALTH_URL=${MONITOR_HEALTH_URL:-http://127.0.0.1:8082/health}
DATA_DIR=${MONITOR_DATA_DIR:-/var/lib/achatroom-report}
DISK_PATHS=${MONITOR_DISK_PATHS:-/ /var/lib/docker /var/lib/achatroom-report}
DISK_LIMIT=${MONITOR_DISK_LIMIT:-80}          # percent
CONNTRACK_COUNT=${MONITOR_CONNTRACK_COUNT:-/proc/sys/net/netfilter/nf_conntrack_count}
CONNTRACK_MAX=${MONITOR_CONNTRACK_MAX:-/proc/sys/net/netfilter/nf_conntrack_max}
CONNTRACK_LIMIT=${MONITOR_CONNTRACK_LIMIT:-80} # percent
REBOOT_FILE=${MONITOR_REBOOT_FILE:-/var/run/reboot-required}
REBOOT_HOURS=${MONITOR_REBOOT_HOURS:-26}
WAIT_MINUTES=${MONITOR_WAIT_MINUTES:-1200}    # 20 hours: Apple expects action within 24
MAX_REPORTS=20000                             # the store's limits (internal/reports)
MAX_BYTES=$((8 * 1024 * 1024 * 1024))
FLOOD=${MONITOR_FLOOD:-20}                    # sender_limited in an hour that is a flood

FAILS=()
fail() { FAILS+=("$*"); }

# saved KEY prints the value install.sh stored in the .env file, or nothing. The file
# is read, never sourced.
saved() {
	[ -r "$ENV_FILE" ] || return 0
	awk -v key="$1" 'index($0, key "=") == 1 && !found { print substr($0, length(key) + 2); found = 1 }' "$ENV_FILE"
}

# counter NAME LINE prints NAME's value in a counter line, or nothing.
counter() {
	sed -n "s/.* $1=\([0-9][0-9]*\).*/\1/p" <<<" $2"
}

# delta NAME FIRST LAST: how much a running total grew between two counter lines. A
# restart in between starts the totals from zero again.
delta() {
	local a b
	a=$(counter "$1" "$2")
	b=$(counter "$1" "$3")
	a=${a:-0} b=${b:-0}
	if [ "$b" -ge "$a" ]; then echo $((b - a)); else echo "$b"; fi
}

mtime_of() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }
ctime_of() { stat -c %Z "$1" 2>/dev/null || stat -f %c "$1"; }

check_container() {
	local running
	running=$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null) || running=""
	[ "$running" = true ] || fail "report container not running"
}

check_health() {
	local answer
	answer=$(curl -fsS -m 5 "$HEALTH_URL" 2>/dev/null) || answer=""
	[ "$answer" = ok ] || fail "report /health does not answer ok"
}

check_counters() {
	local logs lines first last stored bytes n
	logs=$(docker logs --since 70m "$CONTAINER" 2>&1)
	if grep -q -e 'deleting old reports:' -e 'reading the store:' <<<"$logs"; then
		fail "the service cannot read or clean its store"
	fi
	if [ -z "$(grep ' reports_accepted=' <<<"$logs")" ]; then
		fail "no counter line from the service in 70 minutes"
		return
	fi
	# The last two lines, an hour apart; after a restart there may be only one, whose
	# totals then count from the start.
	lines=$(docker logs --since 130m "$CONTAINER" 2>&1 | grep ' reports_accepted=' | tail -n 2)
	last=$(tail -n 1 <<<"$lines")
	first=$(head -n 1 <<<"$lines")
	[ "$first" != "$last" ] || first=""

	stored=$(counter stored "$last")
	bytes=$(counter stored_bytes "$last")
	[ -z "$stored" ] || [ $((stored * 100)) -lt $((MAX_REPORTS * 80)) ] ||
		fail "store holds $stored reports, $((stored * 100 / MAX_REPORTS)) % of $MAX_REPORTS"
	[ -z "$bytes" ] || [ $((bytes * 100)) -lt $((MAX_BYTES * 80)) ] ||
		fail "store at $((bytes * 100 / MAX_BYTES)) % of 8 GB"

	n=$(delta rate_limited "$first" "$last")
	[ "$n" -eq 0 ] || fail "$n reports refused by the service-wide limit in the last hour"
	n=$(delta store_full "$first" "$last")
	[ "$n" -eq 0 ] || fail "$n reports refused because the store is full"
	n=$(delta sender_limited "$first" "$last")
	[ "$n" -lt "$FLOOD" ] || fail "$n reports refused by the per-address limit in the last hour (a flood?)"
}

# The kernel's table of tracked connections. While it is full the kernel drops new
# connections before they reach the service, which stays healthy and sees nothing of it.
# A host that tracks no connections has no such files and nothing to check.
check_conntrack() {
	[ -r "$CONNTRACK_COUNT" ] && [ -r "$CONNTRACK_MAX" ] || return 0
	local count max
	count=$(<"$CONNTRACK_COUNT")
	max=$(<"$CONNTRACK_MAX")
	case "$count" in "" | *[!0-9]*) return 0 ;; esac
	case "$max" in "" | 0 | *[!0-9]*) return 0 ;; esac
	[ $((count * 100)) -lt $((max * CONNTRACK_LIMIT)) ] ||
		fail "connection table at $((count * 100 / max)) % of $max"
}

check_disks() {
	local path line use mount seen=" "
	for path in $DISK_PATHS; do
		[ -e "$path" ] || continue
		line=$(df -P "$path" 2>/dev/null | awk 'NR == 2 { sub(/%/, "", $5); print $5, $6 }')
		[ -n "$line" ] || continue
		use=${line%% *}
		mount=${line#* }
		case "$seen" in *" $mount "*) continue ;; esac
		seen="$seen$mount "
		[ "$use" -lt "$DISK_LIMIT" ] || fail "disk $mount at $use %"
	done
}

check_reboot() {
	[ -e "$REBOOT_FILE" ] || return 0
	local hours=$((($(date +%s) - $(mtime_of "$REBOOT_FILE")) / 3600))
	[ "$hours" -lt "$REBOOT_HOURS" ] || fail "reboot pending for $hours hours"
}

# waiting prints a reason when a report has waited WAIT_MINUTES since the last pull.
waiting() {
	local marker="$DATA_DIR/pulled" since=0 now oldest="" count=0 f t
	[ -e "$marker" ] && since=$(mtime_of "$marker")
	now=$(date +%s)
	for f in "$DATA_DIR"/reports/*.sealed; do
		[ -e "$f" ] || continue
		t=$(ctime_of "$f")
		[ "$t" -gt "$since" ] || continue
		count=$((count + 1))
		if [ -z "$oldest" ] || [ "$t" -lt "$oldest" ]; then oldest=$t; fi
	done
	[ -n "$oldest" ] || return 0
	local minutes=$(((now - oldest) / 60))
	[ "$minutes" -ge "$WAIT_MINUTES" ] || return 0
	echo "reports: $count waiting since the last pull, the oldest for $((minutes / 60)) hours"
}

# ping URL [REASON]: the URL goes to curl on its standard input, not on its command
# line, so that other processes cannot read the secret token from the process list.
ping() {
	if [ $# -eq 1 ]; then
		printf 'url = "%s"\n' "$1" | curl -fsS -m 10 --retry 2 --retry-delay 3 -o /dev/null -K -
	else
		printf 'url = "%s/fail"\n' "$1" | curl -fsS -m 10 --retry 2 --retry-delay 3 -o /dev/null \
			-H 'Content-Type: text/plain; charset=utf-8' --data-binary "$2" -K -
	fi
}

# report NAME URL REASON: pings and prints one line; returns 1 if the ping failed.
report() {
	local ok_line="$1: ok"
	if [ -z "$3" ]; then
		ping "$2" || { echo "$ok_line, but the heartbeat ping failed" >&2 && return 1; }
		echo "$ok_line"
	else
		ping "$2" "$3" || { echo "$3 (and the failure ping failed)" >&2 && return 1; }
		echo "$3"
	fi
}

main() {
	local only_check=0
	case "${1:-}" in
	--check) only_check=1 ;;
	"") ;;
	-h | --help) sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//' && return 0 ;;
	*) echo "unknown option: $1" >&2 && return 2 ;;
	esac

	check_container
	check_health
	check_counters
	check_conntrack
	check_disks
	check_reboot

	local reason="" waits
	if [ ${#FAILS[@]} -gt 0 ]; then
		reason="report server: $(printf '%s; ' "${FAILS[@]}")"
		reason=${reason%; }
		reason=${reason:0:450}
	fi
	waits=$(waiting)

	if [ "$only_check" = 1 ]; then
		echo "${reason:-report server: ok}"
		echo "${waits:-reports: ok}"
		return 0
	fi

	local url moderation status=0
	url=$(saved HEARTBEAT_URL)
	moderation=$(saved MODERATION_URL)
	if [ -z "$url" ]; then
		echo "no HEARTBEAT_URL in $ENV_FILE; set it with install.sh --heartbeat-url" >&2
		return 2
	fi
	report "report server" "$url" "$reason" || status=1
	if [ -n "$moderation" ]; then
		report reports "$moderation" "$waits" || status=1
	fi
	return "$status"
}

main "$@"
