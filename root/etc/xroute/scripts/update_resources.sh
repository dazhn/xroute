#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2022-2025 ImmortalWrt.org

NAME="xroute"

RESOURCES_DIR="/etc/$NAME/resources"
mkdir -p "$RESOURCES_DIR"

RUN_DIR="/var/run/$NAME"
LOG_PATH="$RUN_DIR/$NAME.log"
mkdir -p "$RUN_DIR"

log() {
	echo -e "$(date "+%Y-%m-%d %H:%M:%S") $*" >> "$LOG_PATH"
}

to_upper() {
	echo -e "$1" | tr "[a-z]" "[A-Z]"
}

fetch_sha256() {
	local curl_api="$1"
	local proxy_arg="$2"
	local listrepo="$3"
	local list_sha="$4"
	local repopath="$5"
	local release_url="$6"
	local u sha=""

	for u in \
		$( [ -n "$list_sha" ] && printf '%s\n%s\n%s\n' \
			"https://fastly.jsdelivr.net/gh/$listrepo@$list_sha/$repopath.sha256sum" \
			"https://cdn.jsdelivr.net/gh/$listrepo@$list_sha/$repopath.sha256sum" \
			"https://raw.githubusercontent.com/$listrepo/$list_sha/$repopath.sha256sum" ) \
		"$release_url"; do
		[ -n "$u" ] || continue
		if [ -n "$proxy_arg" ]; then
			sha="$($curl_api $proxy_arg "$u" 2>/dev/null | awk '{print $1}')"
			[ -n "$sha" ] && break
		fi
		sha="$($curl_api "$u" 2>/dev/null | awk '{print $1}')"
		[ -n "$sha" ] && break
	done
	printf '%s' "$sha"
}

check_list_update() {
	local listtype="$1"
	local source="$2"
	local listrepo="$3"
	local listref="$4"
	local repopath="$5"
	local assetname="$6"
	local is_gz="$7"
	local fixed_tag="$8"
	local lock="$RUN_DIR/update_resources-$listtype.lock"
	local status_file="$RUN_DIR/update_resources-$listtype.status"
	local curl_api="curl -fsSL --connect-timeout 10 --max-time 20"
	local curl_dl="curl -fsSL --connect-timeout 15 --max-time 300 --speed-limit 10240 --speed-time 20"
	local http_port="$(uci -q get xroute.infra.http_port 2>/dev/null || echo 5334)"
	local proxy_arg=""
	if pgrep -f "/var/run/xroute/xray-c.json" >/dev/null 2>&1; then
		proxy_arg="-x http://127.0.0.1:$http_port"
	fi

	exec 200>"$lock"
	if ! flock -n 200 >/dev/null 2>&1; then
		log "[$(to_upper "$listtype")] A task is already running."
		return 2
	fi

	printf '{"state":"running","code":100,"src":"%s"}\n' "$source" > "$status_file"

	local list_sha=""
	local list_ver=""
	local rel_tag=""

	if [ -n "$listref" ] && [ -n "$repopath" ]; then
		local api_url="https://api.github.com/repos/$listrepo/commits?sha=$listref&path=$repopath&per_page=1"
		local list_info=""
		if [ -n "$proxy_arg" ]; then
			list_info="$($curl_api $proxy_arg "$api_url" 2>/dev/null)"
		fi
		if [ -z "$list_info" ]; then
			list_info="$($curl_api "$api_url" 2>/dev/null)"
			[ -n "$list_info" ] && proxy_arg=""
		fi
		list_sha="$(printf '%s' "$list_info" | jsonfilter -qe "@[0].sha")"
		list_ver="$(printf '%s' "$list_info" | jsonfilter -qe "@[0].commit.message" | grep -Eo "[0-9-]+" | head -n 1 | tr -d '-')"
		if [ -z "$list_ver" ] && [ -n "$list_sha" ]; then
			list_ver="$(printf '%s' "$list_info" | jsonfilter -qe "@[0].commit.committer.date" | cut -c1-10 | tr -d '-')"
		fi
	fi

	# Query GitHub release metadata (fixed tag or latest) when commits API unavailable or skipped
	if [ -z "$list_ver" ]; then
		local rel_api="https://api.github.com/repos/$listrepo/releases/latest"
		[ -n "$fixed_tag" ] && rel_api="https://api.github.com/repos/$listrepo/releases/tags/$fixed_tag"
		local rel_info=""
		if [ -n "$proxy_arg" ]; then
			rel_info="$($curl_api $proxy_arg "$rel_api" 2>/dev/null)"
		fi
		if [ -z "$rel_info" ]; then
			rel_info="$($curl_api "$rel_api" 2>/dev/null)"
			[ -n "$rel_info" ] && proxy_arg=""
		fi
		rel_tag="$(printf '%s' "$rel_info" | jsonfilter -qe "@.tag_name")"
		list_ver="$(printf '%s' "$rel_tag" | grep -Eo "[0-9-]+" | head -n 1 | tr -d '-')"
		if [ -z "$list_ver" ] && [ -n "$rel_info" ]; then
			list_ver="$(printf '%s' "$rel_info" | jsonfilter -qe "@.published_at" | cut -c1-10 | tr -d '-')"
		fi
	fi

	if [ -z "$list_ver" ]; then
		log "[$(to_upper "$listtype")] Failed to get the latest version from $source ($listrepo), please retry later."
		printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
		return 1
	fi

	local local_list_ver="$(cat "$RESOURCES_DIR/$listtype.ver" 2>"/dev/null" || echo "NOT FOUND")"
	local local_list_src="$(cat "$RESOURCES_DIR/$listtype.src" 2>"/dev/null" || echo "loyalsoldier")"
	if [ "$local_list_ver" = "$list_ver" ] && [ "$local_list_src" = "$source" ] && [ -s "$RESOURCES_DIR/$listtype.dat" ]; then
		log "[$(to_upper "$listtype")] Current version: $list_ver ($source)."
		log "[$(to_upper "$listtype")] You're already at the latest version."
		printf '{"state":"uptodate","code":3,"ver":"%s","src":"%s"}\n' "$list_ver" "$source" > "$status_file"
		return 3
	else
		log "[$(to_upper "$listtype")] Local: $local_list_ver ($local_list_src), latest: $list_ver ($source)."
	fi

	# Download directly into RESOURCES_DIR to avoid filling RAM tmpfs on large packs (e.g. runetfreedom 90MB)
	local tmp_dl="$RESOURCES_DIR/.dl_${listtype}_$$.tmp"
	local release_dl=""
	local release_latest_dl=""
	if [ -n "$fixed_tag" ]; then
		release_dl="https://github.com/$listrepo/releases/download/$fixed_tag/$assetname"
	else
		release_dl="https://github.com/$listrepo/releases/download/${rel_tag:-$list_ver}/$assetname"
		release_latest_dl="https://github.com/$listrepo/releases/latest/download/$assetname"
	fi
	local release_sha_url="${release_dl}.sha256sum"
	local dl_ok=0
	local dl_url

	for dl_url in \
		$( [ -n "$list_sha" ] && [ -n "$repopath" ] && printf '%s\n%s\n%s\n' \
			"https://fastly.jsdelivr.net/gh/$listrepo@$list_sha/$repopath" \
			"https://cdn.jsdelivr.net/gh/$listrepo@$list_sha/$repopath" \
			"https://raw.githubusercontent.com/$listrepo/$list_sha/$repopath" ) \
		"$release_dl" \
		"$release_latest_dl"; do
		[ -n "$dl_url" ] || continue
		rm -f "$tmp_dl"
		if [ -n "$proxy_arg" ]; then
			if $curl_dl $proxy_arg "$dl_url" -o "$tmp_dl" 2>/dev/null && [ -s "$tmp_dl" ]; then
				dl_ok=1
				break
			fi
		fi
		rm -f "$tmp_dl"
		if $curl_dl "$dl_url" -o "$tmp_dl" 2>/dev/null && [ -s "$tmp_dl" ]; then
			dl_ok=1
			break
		fi
	done
	if [ "$dl_ok" != "1" ]; then
		rm -f "$tmp_dl"
		log "[$(to_upper "$listtype")] Update failed ($source)."
		printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
		return 1
	fi

	if [ "$(wc -c < "$tmp_dl")" -lt 51200 ]; then
		rm -f "$tmp_dl"
		log "[$(to_upper "$listtype")] Downloaded file is too small, aborting."
		printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
		return 1
	fi

	if command -v sha256sum >/dev/null 2>&1; then
		local expected_sha
		expected_sha="$(fetch_sha256 "$curl_api" "$proxy_arg" "$listrepo" "$list_sha" "$repopath" "$release_sha_url")"
		if [ -n "$expected_sha" ]; then
			local actual_sha
			actual_sha="$(sha256sum "$tmp_dl" | awk '{print $1}')"
			if [ "$actual_sha" != "$expected_sha" ]; then
				rm -f "$tmp_dl"
				log "[$(to_upper "$listtype")] SHA256 checksum mismatch (expected $expected_sha, got $actual_sha), aborting."
				printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
				return 1
			fi
			log "[$(to_upper "$listtype")] SHA256 verified ($actual_sha)."
		fi
	fi

	if [ -z "$expected_sha" ]; then
		log "[$listtype] No checksum available; validating GeoData structure."
	fi
	local target="$RESOURCES_DIR/$listtype.dat"
	local tmp_target="$RESOURCES_DIR/.$listtype.dat.tmp.$$"
	local ver_target="$RESOURCES_DIR/$listtype.ver"
	local tmp_ver="$RESOURCES_DIR/.$listtype.ver.tmp.$$"
	local src_target="$RESOURCES_DIR/$listtype.src"
	local tmp_src="$RESOURCES_DIR/.$listtype.src.tmp.$$"

	if [ "$is_gz" = "1" ]; then
		if ! gzip -dc "$tmp_dl" > "$tmp_target" 2>/dev/null; then
			rm -f "$tmp_target" "$tmp_dl"
			log "[$(to_upper "$listtype")] Failed to decompress .dat.gz archive."
			printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
			return 1
		fi
		rm -f "$tmp_dl"
		if [ "$(wc -c < "$tmp_target")" -lt 102400 ]; then
			rm -f "$tmp_target"
			log "[$(to_upper "$listtype")] Decompressed file is too small, aborting."
			printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
			return 1
		fi
	else
		if [ "$(wc -c < "$tmp_dl")" -lt 102400 ]; then
			rm -f "$tmp_dl"
			log "[$(to_upper "$listtype")] Downloaded .dat file is too small, aborting."
			printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
			return 1
		fi
		mv -f "$tmp_dl" "$tmp_target" || {
			rm -f "$tmp_target" "$tmp_dl"
			log "[$(to_upper "$listtype")] Failed to stage updated file."
			printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
			return 1
		}
	fi

	if ! XR_DAT="$tmp_target" ucode -S -e '
		import { readfile } from "fs";
		import { parseGeoDatTags } from "/etc/xroute/scripts/xroute.uc";
		exit(length(parseGeoDatTags(readfile(getenv("XR_DAT")))) ? 0 : 1);
	'; then
		rm -f "$tmp_target"
		log "[$listtype] No readable GeoData tags. Retaining current file."
		printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
		return 1
	fi

	if ! chmod 0644 "$tmp_target" || ! mv -f "$tmp_target" "$target"; then
		rm -f "$tmp_target"
		log "[$(to_upper "$listtype")] Failed to install updated file."
		printf '{"state":"failed","code":1,"src":"%s"}\n' "$source" > "$status_file"
		return 1
	fi

	if printf '%s\n' "$list_ver" > "$tmp_ver" && chmod 0644 "$tmp_ver"; then
		mv -f "$tmp_ver" "$ver_target"
	else
		rm -f "$tmp_ver"
	fi
	if printf '%s\n' "$source" > "$tmp_src" && chmod 0644 "$tmp_src"; then
		mv -f "$tmp_src" "$src_target"
	else
		rm -f "$tmp_src"
	fi

	rm -f "$RUN_DIR/geodata_tags_cache.json"
	log "[$(to_upper "$listtype")] Successfully updated ($source: $list_ver)."
	printf '{"state":"done","code":0,"ver":"%s","src":"%s"}\n' "$list_ver" "$source" > "$status_file"

	return 0
}

resolve_source() {
	local rtype="$1"
	local override="$2"
	local s="$override"
	if [ -z "$s" ]; then
		s="$(uci -q get "xroute.config.${rtype}_source" 2>/dev/null)"
	fi
	if [ -z "$s" ]; then
		s="$(uci -q get xroute.config.geodata_source 2>/dev/null)"
	fi
	case "$s" in
	"xtls"|"loyalsoldier"|"metacubex"|"chocolate4u"|"dustinwin"|"runetfreedom")
		printf '%s' "$s"
		;;
	*)
		printf '%s' "xtls"
		;;
	esac
}

case "$1" in
"geoip")
	SRC="$(resolve_source "geoip" "$2")"
	case "$SRC" in
	"xtls")
		check_list_update "geoip" "xtls" "XTLS/Xray-rules-dat" "release" "geoip/geoip-lite.dat.gz" "geoip-lite.dat.gz" "1" ""
		;;
	"metacubex")
		check_list_update "geoip" "metacubex" "MetaCubeX/meta-rules-dat" "release" "geoip.dat" "geoip.dat" "0" "latest"
		;;
	"chocolate4u")
		check_list_update "geoip" "chocolate4u" "Chocolate4U/Iran-v2ray-rules" "release" "geoip.dat" "geoip.dat" "0" ""
		;;
	"dustinwin")
		check_list_update "geoip" "dustinwin" "DustinWin/ruleset_geodata" "" "" "geoip-all.dat" "0" "mihomo-geodata"
		;;
	"runetfreedom")
		check_list_update "geoip" "runetfreedom" "runetfreedom/russia-v2ray-rules-dat" "release" "geoip.dat" "geoip.dat" "0" ""
		;;
	*)
		check_list_update "geoip" "loyalsoldier" "Loyalsoldier/v2ray-rules-dat" "release" "geoip.dat" "geoip.dat" "0" ""
		;;
	esac
	;;
"geosite")
	SRC="$(resolve_source "geosite" "$2")"
	case "$SRC" in
	"xtls")
		check_list_update "geosite" "xtls" "XTLS/Xray-rules-dat" "release" "geosite/geosite.dat.gz" "geosite.dat.gz" "1" ""
		;;
	"metacubex")
		check_list_update "geosite" "metacubex" "MetaCubeX/meta-rules-dat" "release" "geosite.dat" "geosite.dat" "0" "latest"
		;;
	"chocolate4u")
		check_list_update "geosite" "chocolate4u" "Chocolate4U/Iran-v2ray-rules" "release" "geosite.dat" "geosite.dat" "0" ""
		;;
	"dustinwin")
		check_list_update "geosite" "dustinwin" "DustinWin/ruleset_geodata" "" "" "geosite-all.dat" "0" "mihomo-geodata"
		;;
	"runetfreedom")
		check_list_update "geosite" "runetfreedom" "runetfreedom/russia-v2ray-rules-dat" "release" "geosite.dat" "geosite.dat" "0" ""
		;;
	*)
		check_list_update "geosite" "loyalsoldier" "Loyalsoldier/v2ray-rules-dat" "release" "geosite.dat" "geosite.dat" "0" ""
		;;
	esac
	;;
*)
	echo -e "Usage: $0 <geoip / geosite> [xtls|loyalsoldier|metacubex|chocolate4u|dustinwin|runetfreedom]"
	exit 1
	;;
esac
