#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2023-2026 ImmortalWrt.org / XRoute

SCRIPTS_DIR="/etc/xroute/scripts"
RUN_DIR="/var/run/xroute"

xray_changed="0"
nft_changed="0"

if "$SCRIPTS_DIR"/update_resources.sh "geoip"; then
	xray_changed="1"
	nft_changed="1"
fi

if "$SCRIPTS_DIR"/update_resources.sh "geosite"; then
	xray_changed="1"
fi

if [ -f "$SCRIPTS_DIR/update_rule_subs.uc" ]; then
	rsub_out="$(/usr/bin/ucode -S "$SCRIPTS_DIR/update_rule_subs.uc" 2>/dev/null)"
	if printf '%s' "$rsub_out" | grep -Eq '"compiled":[[:space:]]*\{'; then
		xray_changed="1"
		# Check whether kernel nftables ruleset actually changed before choosing L3 reload
		new_nft="$RUN_DIR/.cron_check.nft"
		if /usr/bin/utpl -S "$SCRIPTS_DIR/firewall_post.ut" > "$new_nft" 2>/dev/null; then
			if [ ! -s "$RUN_DIR/rules.nft" ] || ! cmp -s "$new_nft" "$RUN_DIR/rules.nft"; then
				nft_changed="1"
			fi
		else
			nft_changed="1"
		fi
		rm -f "$new_nft"
	fi
fi

"$SCRIPTS_DIR"/update_subscriptions.uc

if [ "$xray_changed" = "1" ] && [ "$(uci -q get xroute.config.enabled)" = "1" ]; then
	if [ "$nft_changed" = "1" ]; then
		/etc/init.d/xroute reload >/dev/null 2>&1
	else
		(/etc/init.d/xroute fast_reload_xray || /etc/init.d/xroute reload) >/dev/null 2>&1
	fi
fi
