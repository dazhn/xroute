#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2022-2026 ImmortalWrt.org / XRoute

NAME="xroute"

main_max_kb="128"
xray_max_kb="256"
xray_dns_max_kb="64"
main_log_file="/var/run/$NAME/$NAME.log"
xrayc_log_file="/var/run/$NAME/xray-c.log"
xraydns_log_file="/var/run/$NAME/xray-dns.log"

get_api_port() {
	local p
	p="$(uci -q get "$NAME.infra.api_port")"
	case "$p" in
		''|*[!0-9]*) p="5329" ;;
	esac
	echo "$p"
}

trim_log() {
	local file="$1"
	local max_kb="$2"
	local keep_lines="$3"
	[ -s "$file" ] || return 1
	local size
	size="$(wc -c < "$file" 2>/dev/null || echo 0)"
	[ "$(( ${size:-0} / 1024 ))" -lt "$max_kb" ] && return 1
	local tmp="${file}.trim"
	if [ "$file" = "$xraydns_log_file" ]; then
		# Keep complete recent lines, leaving headroom before the next trim.
		tail -c "$((max_kb * 768))" "$file" 2>/dev/null | sed '1d' > "$tmp" || return 1
		# A single oversized line has no complete tail to keep.
		if [ ! -s "$tmp" ]; then
			rm -f "$tmp"
			: > "$file"
			return $?
		fi
	else
		tail -n "$keep_lines" "$file" > "$tmp" 2>/dev/null
	fi
	if [ -s "$tmp" ]; then
		cat "$tmp" > "$file" 2>/dev/null
		rm -f "$tmp"
	else
		rm -f "$tmp"
		return 1
	fi
	return 0
}

while true; do
	trim_log "$main_log_file" "$main_max_kb" 400 || true
	xray_trimmed=0
	trim_log "$xrayc_log_file" "$xray_max_kb" 1500 && xray_trimmed=1
	trim_log "$xraydns_log_file" "$xray_dns_max_kb" 0 && xray_trimmed=1
	core=/usr/bin/xray
	[ ! -x /usr/libexec/xroute/xray ] || core=/usr/libexec/xroute/xray
	if [ "$xray_trimmed" = "1" ] && [ -x "$core" ]; then
		"$core" api restartlogger --server="127.0.0.1:$(get_api_port)" -t 2 >/dev/null 2>&1 || true
	fi
	sleep 5
done
