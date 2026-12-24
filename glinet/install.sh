#!/bin/sh
# Install or uninstall the native GL.iNet 4.x Web UI for XRoute.
# Usage:
#   sh xroute-glinet-ui_*.sh            # Offline self-contained install (from Release)
#   sh xroute-glinet-ui_*.sh uninstall  # Remove GL.iNet Web UI integration
#   curl -fsSL https://raw.githubusercontent.com/dazhn/xroute/main/glinet/install.sh | sh

set -e

RAW_BASE="${XROUTE_GLINET_RAW_BASE:-https://raw.githubusercontent.com/dazhn/xroute/main/glinet}"
FILES="menu.json validator.lua rpc_xroute.lua gl-sdk4-ui-xroute.common.js"

MENU_DST="/usr/share/oui/menu.d/xroute.json"
VAL_DST="/usr/share/gl-validator.d/xroute.lua"
RPC_DST="/usr/lib/oui-httpd/rpc/xroute"
JS_DST="/www/views/gl-sdk4-ui-xroute.common.js"
JS_GZ_DST="${JS_DST}.gz"

if [ "$(id -u)" -ne 0 ]; then
	echo "Please run as root." >&2
	exit 1
fi

# GL.iNet caches Lua RPC handlers in each nginx worker. procd reload may
# return success without signalling nginx when nginx.conf is unchanged.
reload_ui() {
	if command -v nginx >/dev/null 2>&1 && [ -f /etc/nginx/nginx.conf ]; then
		nginx -t -c /etc/nginx/nginx.conf >/dev/null 2>&1 || return 1
		nginx -s reload -c /etc/nginx/nginx.conf && return 0
	fi
	/etc/init.d/nginx restart
}

ACTION="${1:-install}"
case "$ACTION" in
uninstall)
	rm -f "$MENU_DST" "$VAL_DST" "$RPC_DST" "$JS_DST" "$JS_GZ_DST"
	if ! reload_ui; then
		echo "Warning: failed to restart/reload nginx." >&2
	fi
	echo "XRoute GL.iNet UI uninstalled."
	exit 0
	;;
install)
	;;
*)
	echo "Usage: $0 [install|uninstall]" >&2
	exit 1
	;;
esac

if ! ubus list xroute 2>/dev/null | grep -qx xroute; then
	echo "Install or update the XRoute backend package first. The xroute ubus service is required." >&2
	exit 1
fi

if [ ! -d /usr/share/oui ] || [ ! -d /usr/lib/oui-httpd ] || [ ! -d /www/views ]; then
	echo "GL.iNet web interface not found. Use LuCI on standard OpenWrt." >&2
	exit 1
fi

TMP_DIR="$(mktemp -d /tmp/xroute-glinet.XXXXXXXX)" || exit 1
cleanup() {
	for dest in "$VAL_DST" "$RPC_DST" "$JS_DST" "$JS_GZ_DST" "$MENU_DST"; do rm -f "$dest.xr-new.$$"; done
	[ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

SRC_DIR=""
MARKER="__XROUTE_""ARCHIVE__"
ARCHIVE_LINE=""
if [ -f "$0" ]; then
	ARCHIVE_LINE="$(awk -v m="$MARKER" '$0 == m { print NR + 1; exit 0 }' "$0" 2>/dev/null || true)"
fi

if [ -n "$ARCHIVE_LINE" ]; then
	tail -n +"$ARCHIVE_LINE" "$0" | tar -xzf - -C "$TMP_DIR"
	SRC_DIR="$TMP_DIR"
else
	SCRIPT_DIR=""
	if [ -f "$0" ]; then
		SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
	fi
	if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/menu.json" ] && [ -f "$SCRIPT_DIR/gl-sdk4-ui-xroute.common.js" ]; then
		SRC_DIR="$SCRIPT_DIR"
	else
		echo "Downloading XRoute GL.iNet UI files..."
		for f in $FILES; do
			if command -v curl >/dev/null 2>&1; then
				curl -fsSL --connect-timeout 10 --max-time 90 "${RAW_BASE}/${f}" -o "${TMP_DIR}/${f}"
			elif command -v wget >/dev/null 2>&1; then
				wget -qO "${TMP_DIR}/${f}" "${RAW_BASE}/${f}"
			else
				echo "Error: neither curl nor wget is available." >&2
				exit 1
			fi
		done
		SRC_DIR="$TMP_DIR"
	fi
fi

for f in $FILES; do
	if [ ! -s "$SRC_DIR/$f" ]; then
		echo "Missing required file: $SRC_DIR/$f" >&2
		exit 1
	fi
done

# Validate and compress before replacing any files on the overlay.
if command -v jsonfilter >/dev/null 2>&1; then
	jsonfilter -i "$SRC_DIR/menu.json" -e '@' >/dev/null || exit 1
fi
if command -v luac >/dev/null 2>&1; then
	luac -p "$SRC_DIR/validator.lua" && luac -p "$SRC_DIR/rpc_xroute.lua" || exit 1
fi
gzip -9c "$SRC_DIR/gl-sdk4-ui-xroute.common.js" > "$TMP_DIR/view.gz"
mkdir -p /usr/share/oui/menu.d /usr/share/gl-validator.d /usr/lib/oui-httpd/rpc /www/views

stage() {
	cp "$1" "$2.xr-new.$$" && chmod 644 "$2.xr-new.$$"
}
stage "$SRC_DIR/menu.json" "$MENU_DST"
stage "$SRC_DIR/validator.lua" "$VAL_DST"
stage "$SRC_DIR/rpc_xroute.lua" "$RPC_DST"
stage "$SRC_DIR/gl-sdk4-ui-xroute.common.js" "$JS_DST"
stage "$TMP_DIR/view.gz" "$JS_GZ_DST"
for dest in "$VAL_DST" "$RPC_DST" "$JS_DST" "$JS_GZ_DST" "$MENU_DST"; do
	mv -f "$dest.xr-new.$$" "$dest"
done

if ! reload_ui; then
	echo "Unable to activate GL.iNet UI. Check nginx configuration." >&2
	exit 1
fi
echo "XRoute GL.iNet UI installed. Refresh the GL.iNet Admin Panel to open Applications -> XRoute."
exit 0
