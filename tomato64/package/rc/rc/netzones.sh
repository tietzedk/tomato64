#!/bin/sh

ZONE_DIR=/jffs/zones
OVERRIDE_HOOK=/jffs/scripts/netzones
LOCK_DIR=/var/run/netzones.lock
LOAD_FAILED_MARKER=/var/run/netzones-load-failed
RETRY_STATE=/var/run/netzones-retry-count
RETRY_DIR=/var/run/netzones-retry-pending
ZONE_REFRESH_HOURS=24

log()
{
	logger -t netzones "$*"
}

load_modules()
{
	modprobe xt_set >/dev/null 2>&1
	modprobe ip_set >/dev/null 2>&1
	modprobe ip_set_hash_net >/dev/null 2>&1
}

country_codes_valid()
{
	codes=$1
	[ -n "$codes" ] || return 1
	case "$codes" in
		*[!A-Za-z,]*|,*|*,|*,,*) return 1 ;;
	esac

	old_ifs=$IFS
	IFS=,
	set -- $codes
	IFS=$old_ifs
	for code do
		case "$code" in
			[A-Za-z][A-Za-z]) ;;
			*) return 1 ;;
		esac
	done
	return 0
}

country_file()
{
	country=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
	case "$2" in
		inet) printf '%s/%s.zone\n' "$ZONE_DIR" "$country" ;;
		inet6) printf '%s/%s.zone.ipv6\n' "$ZONE_DIR" "$country" ;;
	esac
}

zone_is_stale()
{
	[ ! -s "$1" ] && return 0

	now=$(date +%s) || return 0
	mtime=$(stat -c %Y "$1" 2>/dev/null) || return 0
	[ "$((now - mtime))" -ge "$((ZONE_REFRESH_HOURS * 3600))" ]
}

validate_zone_file()
{
	validate_file=$1
	validate_family=$2
	validate_set=$3
	validate_count=0

	ipset -exist -X "$validate_set" >/dev/null 2>&1
	ipset -exist -N "$validate_set" hash:net family "$validate_family" || return 1
	while IFS= read -r validate_network || [ -n "$validate_network" ]; do
		[ -n "$validate_network" ] || continue
		case "$validate_network" in
			\#*) continue ;;
			*[!0-9a-fA-F:./]*)
				ipset -exist -X "$validate_set" >/dev/null 2>&1
				return 1
				;;
		esac
		validate_count=$((validate_count + 1))
	done < "$validate_file"

	if [ "$validate_count" -eq 0 ] || ! {
		while IFS= read -r validate_network || [ -n "$validate_network" ]; do
			case "$validate_network" in
				""|\#*) continue ;;
			esac
			printf 'add %s %s\n' "$validate_set" "$validate_network"
		done < "$validate_file"
	} | ipset -exist restore; then
		ipset -exist -X "$validate_set" >/dev/null 2>&1
		return 1
	fi

	ipset -exist -X "$validate_set" >/dev/null 2>&1
	return 0
}

download_zone()
{
	url=$1
	target_file=$2
	download_family=$3
	temp_file=$target_file.download
	validation_set=$4

	if ! wget -q -T 30 -O "$temp_file" "$url" ||
	   ! validate_zone_file "$temp_file" "$download_family" "$validation_set"; then
		rm -f "$temp_file"
		log "Failed to download or validate $url"
		return 1
	fi
	if ! mv -f "$temp_file" "$target_file"; then
		log "Cannot cache $url"
		return 1
	fi
	country_data_changed=1
}

download_country()
{
	code=$1
	family=$2
	file=$(country_file "$code" "$family")
	if ! zone_is_stale "$file"; then
		return 0
	fi

	country=$(printf '%s' "$code" | tr 'A-Z' 'a-z')
	if [ "$family" = inet ]; then
		url="https://www.ipdeny.com/ipblocks/data/countries/$country.zone"
		download_zone "$url" "$file" inet geovalid4
	else
		url="https://www.ipdeny.com/ipv6/ipaddresses/aggregated/$country-aggregated.zone"
		download_zone "$url" "$file" inet6 geovalid6
	fi
}

add_country_ranges()
{
	ranges_set=$1
	ranges_family=$2
	ranges_codes=$3

	country_codes_valid "$ranges_codes" || return 1
	old_ifs=$IFS
	IFS=,
	set -- $ranges_codes
	IFS=$old_ifs
	for range_code do
		range_file=$(country_file "$range_code" "$ranges_family")
		[ -s "$range_file" ] || return 1
		range_count=0
		while IFS= read -r range_network || [ -n "$range_network" ]; do
			[ -n "$range_network" ] || continue
			case "$range_network" in
				\#*) continue ;;
				*[!0-9a-fA-F:./]*) return 1 ;;
			esac
			range_count=$((range_count + 1))
		done < "$range_file"
		[ "$range_count" -gt 0 ] || return 1
	done

	{
		for range_code do
			range_file=$(country_file "$range_code" "$ranges_family")
			while IFS= read -r range_network || [ -n "$range_network" ]; do
				case "$range_network" in
					""|\#*) continue ;;
				esac
				printf 'add %s %s\n' "$ranges_set" "$range_network"
			done < "$range_file"
		done
	} | ipset -exist restore
}

apply_zone_overrides()
{
	override_zone=$1
	override_family=$2
	override_set=$3

	if [ -f "$OVERRIDE_HOOK" ]; then
		if [ ! -x "$OVERRIDE_HOOK" ]; then
			log "Zone override hook is not executable: $OVERRIDE_HOOK"
			return 1
		fi
		if ! "$OVERRIDE_HOOK" "$override_zone" "$override_family" "$override_set"; then
			log "Zone override hook failed for zone $override_zone ($override_family)"
			return 1
		fi
	fi

	return 0
}

build_zone_set()
{
	slot=$1
	family=$2
	if [ "$family" = inet ]; then
		suffix=v4
	else
		suffix=v6
	fi
	target_set="geo${slot}${suffix}"
	temp_name="geo${slot}${suffix}t"
	zone_codes=$(nvram get "geo_zone${slot}_countries")

	ipset -exist -N "$target_set" hash:net family "$family" || return 1
	ipset -exist -X "$temp_name" >/dev/null 2>&1
	ipset -exist -N "$temp_name" hash:net family "$family" || return 1
	ipset flush "$temp_name" || return 1

	ranges_loaded=0
	if [ -z "$zone_codes" ]; then
		ranges_loaded=1
	elif country_codes_valid "$zone_codes" && add_country_ranges "$temp_name" "$family" "$zone_codes"; then
		ranges_loaded=1
	fi

	if [ "$ranges_loaded" -eq 1 ] &&
	   apply_zone_overrides "$slot" "$family" "$temp_name" &&
	   ipset swap "$temp_name" "$target_set"; then
		ipset -exist -X "$temp_name" >/dev/null 2>&1
		return 0
	fi

	ipset flush "$target_set" || return 1
	ipset -exist -X "$temp_name" >/dev/null 2>&1
	if [ "$ranges_loaded" -eq 0 ] && [ -n "$zone_codes" ]; then
		log "Zone $slot has no complete $family ranges; its set is empty"
	fi
	return 0
}

ensure_sets()
{
	load_modules
	for slot in 1 2 3 4 5 6 7 8; do
		build_zone_set "$slot" inet || return 1
		if ipset -exist -N "geo${slot}v6" hash:net family inet6; then
			build_zone_set "$slot" inet6 || log "Unable to build IPv6 set for zone $slot"
		fi
	done
	return 0
}

ensure_empty_sets()
{
	load_modules
	for slot in 1 2 3 4 5 6 7 8; do
		ipset -exist -N "geo${slot}v4" hash:net family inet || return 1
		ipset -exist -N "geo${slot}v6" hash:net family inet6 >/dev/null 2>&1 || true
	done
	return 0
}

flush_zone_sets()
{
	for slot in 1 2 3 4 5 6 7 8; do
		ipset flush "geo${slot}v4" || return 1
		if ipset list "geo${slot}v6" >/dev/null 2>&1; then
			ipset flush "geo${slot}v6" || {
				log "Unable to flush IPv6 set for zone $slot"
				return 1
			}
		fi
	done
	return 0
}

sets_ready()
{
	suffix=$1
	for slot in 1 2 3 4 5 6 7 8; do
		ipset list "geo${slot}${suffix}" >/dev/null 2>&1 || return 1
	done
}

refresh_configured_countries()
{
	family=$1
	refresh_failed=0
	for slot in 1 2 3 4 5 6 7 8; do
		codes=$(nvram get "geo_zone${slot}_countries")
		country_codes_valid "$codes" || continue
		old_ifs=$IFS
		IFS=,
		set -- $codes
		IFS=$old_ifs
		for code do
			if ! download_country "$code" "$family"; then
				refresh_failed=1
			fi
		done
	done
	return "$refresh_failed"
}

clear_retry_state()
{
	rm -f "$RETRY_STATE" "$RETRY_DIR/token"
	rmdir "$RETRY_DIR" 2>/dev/null || true
}

schedule_retry()
{
	retry_attempt=1
	if [ -r "$RETRY_STATE" ]; then
		saved_attempt=$(cat "$RETRY_STATE")
		case "$saved_attempt" in
			""|*[!0-9]*) saved_attempt=0 ;;
		esac
		retry_attempt=$((saved_attempt + 1))
	fi
	[ "$retry_attempt" -le 99 ] || retry_attempt=99
	if ! printf '%s\n' "$retry_attempt" > "$RETRY_STATE"; then
		log "Cannot save zone refresh retry count"
		return 1
	fi

	retry_delay=300
	retry_step=1
	while [ "$retry_step" -lt "$retry_attempt" ] && [ "$retry_delay" -lt 21600 ]; do
		retry_delay=$((retry_delay * 2))
		[ "$retry_delay" -le 21600 ] || retry_delay=21600
		retry_step=$((retry_step + 1))
	done

	if ! mkdir "$RETRY_DIR" 2>/dev/null; then
		return 0
	fi
	retry_token="$(date +%s)-$$-$retry_attempt"
	if ! printf '%s\n' "$retry_token" > "$RETRY_DIR/token"; then
		rm -f "$RETRY_DIR/token"
		rmdir "$RETRY_DIR" 2>/dev/null
		log "Cannot schedule zone refresh retry"
		return 1
	fi

	(
		trap - EXIT HUP INT TERM
		sleep "$retry_delay"
		if [ -r "$RETRY_DIR/token" ] &&
		   [ "$(cat "$RETRY_DIR/token")" = "$retry_token" ]; then
			rm -f "$RETRY_DIR/token"
			rmdir "$RETRY_DIR" 2>/dev/null
			"$0" update
		fi
	) >/dev/null 2>&1 &
	log "Zone data refresh failed; retrying in ${retry_delay}s (attempt $retry_attempt)"
	return 0
}

acquire_lock()
{
	if mkdir "$LOCK_DIR" 2>/dev/null; then
		trap 'rm -f "$LOCK_DIR/pid"; rmdir "$LOCK_DIR" 2>/dev/null' EXIT HUP INT TERM
		printf '%s\n' "$$" > "$LOCK_DIR/pid"
		return 0
	fi
	return 1
}

case "$1" in
	load|update) ;;
	ready6)
		sets_ready v6
		exit $?
		;;
	*)
		echo "Usage: $0 {load|update|ready6}" >&2
		exit 2
		;;
esac

zone_refresh_hours=$(nvram get geo_zone_refresh_hours)
case "$zone_refresh_hours" in
	6|12|24|48|72|168|336|720)
		ZONE_REFRESH_HOURS=$zone_refresh_hours
		;;
esac

if ! acquire_lock; then
	sets_ready v4 && exit 0
	exit 1
fi

mkdir -p "$ZONE_DIR" || log "Cannot create $ZONE_DIR"

if [ "$1" = load ]; then
	# Keep selected zones fail-closed while the background update populates sets.
	if ! ensure_empty_sets || ! sets_ready v4 || ! flush_zone_sets; then
		: > "$LOAD_FAILED_MARKER" || log "Cannot record geoblocking initialization failure"
		log "Unable to initialize geoblocking sets"
		exit 1
	fi
	rm -f "$LOAD_FAILED_MARKER" || log "Cannot clear geoblocking initialization failure"
	exit 0
fi

was_ready4=0
if sets_ready v4; then
	was_ready4=1
fi
was_ready6=0
if sets_ready v6; then
	was_ready6=1
fi

if ! ensure_sets || ! sets_ready v4; then
	log "Unable to create IPv4 geoblocking sets"
	exit 1
fi

restart_firewall=0
if [ "$was_ready4" -eq 0 ]; then
	restart_firewall=1
fi
if [ "$was_ready6" -eq 0 ] && sets_ready v6; then
	restart_firewall=1
fi
if [ -e "$LOAD_FAILED_MARKER" ]; then
	restart_firewall=1
fi
if [ "$restart_firewall" -eq 1 ]; then
	if /sbin/service firewall restart; then
		rm -f "$LOAD_FAILED_MARKER" || log "Cannot clear geoblocking initialization failure"
	else
		log "Firewall restart failed after initializing geoblocking sets"
	fi
fi

country_data_changed=0
refresh_configured_countries inet
refresh4_failed=$?
refresh6_failed=0
if sets_ready v6; then
	refresh_configured_countries inet6
	refresh6_failed=$?
fi
if [ "$country_data_changed" -eq 1 ] && ! ensure_sets; then
	log "Unable to rebuild geoblocking sets after refresh"
	exit 1
fi

if [ "$refresh4_failed" -eq 0 ] && [ "$refresh6_failed" -eq 0 ]; then
	clear_retry_state
	exit 0
fi

schedule_retry || log "Unable to schedule zone refresh retry"
exit 1
