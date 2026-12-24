#!/bin/sh
# Invoked by the write-only RPC. Only the component and displayed version come from the UI.
set -eu
umask 077
component="$1"
version="$2"
case "$component" in
	plugin) repo=dazhn/xroute ;;
	xray) repo=XTLS/Xray-core ;;
	*) exit 1 ;;
esac
case "$version" in *[!0-9.]*) exit 1 ;; esac
echo "$version" | grep -Eq '^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$' || exit 1
state=/var/run/xroute-update
mkdir -p "$state"
exec 8>"$state/lock"
flock -n 8 || exit 1
report() {
	stage="$2"
	printf '{"component":"%s","version":"%s","state":"%s","stage":"%s"}\n' "$component" "$version" "$1" "$2" > "$state/next"
	mv -f "$state/next" "$state/state"
}
newer() {
	awk -v a="$1" -v b="$2" 'BEGIN {
		if (split(a,x,"[.]")!=3 || split(b,y,"[.]")!=3) exit 1
		for(i=1;i<=3;i++) if(x[i]+0!=y[i]+0) exit (x[i]+0>y[i]+0 ? 0 : 1)
		exit 1
	}'
}
package_version() {
	if [ "$pkg" = apk ]; then
		apk list --installed luci-app-xroute | sed -n 's/^luci-app-xroute-//p'
	else
		opkg status luci-app-xroute | sed -n 's/^Version: //p'
	fi | sed -En 's/^v?([0-9]+\.[0-9]+\.[0-9]+)(-r?[0-9]+)?( .*)?$/\1/p'
}
space() {
	[ "$(df -k "$1" | awk 'END{print $4}')" -ge "$2" ]
}
fetch() {
	# A failed local proxy must not fall back to a direct connection.
	if [ -n "$proxy" ]; then set -- "$@" -x "$proxy" --noproxy ""; fi
	curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 150 "$@"
}
asset() {
	local name="$1" limit="$2" digest sum
	report busy verify
	digest="$(jsonfilter -i release -e "@.assets[@.name=\"$name\"].digest")"
	echo "$digest" | grep -Eq '^sha256:[0-9a-f]{64}$' || exit 1
	report busy download
	fetch --max-filesize "$limit" -o "$name" "https://github.com/$repo/releases/download/$tag/$name"
	report busy verify
	sum="$(sha256sum "$name")"
	[ "${sum%% *}" = "${digest#sha256:}" ] || exit 1
}
plugin_install() {
	pkg=opkg
	if command -v apk >/dev/null; then pkg=apk; fi
	current="$(package_version)"
	[ -n "$current" ] || exit 1
	repair=0
	if [ "$version" = "$current" ] && [ "$(cat "$state/gl-pending" 2>/dev/null)" = "$version" ]; then
		repair=1
	else
		newer "$version" "$current" || exit 1
	fi
	# Releases before the built-in updater must never replace a development checkout.
	newer "$version" 1.0.20 || exit 1
	report busy space
	space /tmp 8192 && space /usr 4096 || exit 1
	file="luci-app-xroute_${version}_all.$pkg"
	[ "$repair" = 1 ] || asset "$file" 4194304
	gl=""
	if [ -f /www/views/gl-sdk4-ui-xroute.common.js ] || [ -f /usr/lib/oui-httpd/rpc/xroute ]; then
		gl="xroute-glinet-ui_${version}.sh"
		asset "$gl" 2097152
		grep -q '^__XROUTE_ARCHIVE__$' "$gl" || exit 1
		echo "$version" > "$state/gl-pending"
	fi
	umask 022
	report busy install
	if [ "$repair" = 1 ]; then
		[ -n "$gl" ] || exit 1
	elif [ "$pkg" = apk ]; then
		apk add --allow-untrusted "$PWD/$file" 8>&-
	else
		opkg install "$PWD/$file" 8>&-
	fi
	[ "$(package_version)" = "$version" ] || exit 1
	if [ -n "$gl" ]; then
		report busy gl
		sh "$gl" 8>&-
		rm -f "$state/gl-pending"
	fi
}
core_install() {
	core=/usr/bin/xray
	[ ! -x "$bin/xray" ] || core="$bin/xray"
	current="$("$core" version | awk 'NR==1 {print $2}')"
	echo "$current" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' && newer "$version" "$current" || exit 1
	report busy platform
	case "$(uname -m)" in
		aarch64|arm64) file=Xray-linux-arm64-v8a.zip ;;
		x86_64|amd64) file=Xray-linux-64.zip ;;
		*) exit 1 ;;
	esac
	command -v unzip >/dev/null
	report busy space
	space /tmp 32768 && space /usr/libexec 45056 || exit 1
	[ "$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)" -ge 65536 ] || exit 1
	asset "$file" 31457280
	mkdir -p "$bin"
	chmod 755 "$bin"
	unzip -p "$file" xray > "$candidate"
	rm -f "$file"
	chmod 755 "$candidate"
	[ "$("$candidate" version | awk 'NR==1 {print $2}')" = "$version" ] || exit 1
	report busy config
	cfg="$dir/xray-c.json"
	active="$(uci -q get xroute.config.enabled || echo 0)"
	if [ "$active" = 1 ]; then
		# The running JSON may still use a schema removed by the candidate.
		XR_CORE_VERSION="$version" XR_RUN_DIR="$dir" XR_OUTPUT_FILE="$cfg" \
			ucode -S /etc/xroute/scripts/generate_client.uc
		[ -s "$cfg" ] || exit 1
		XRAY_LOCATION_ASSET=/etc/xroute/resources GOMEMLIMIT=64MiB "$candidate" run -test -c "$cfg"
	fi
	report busy install
	mv -f "$candidate" "$bin/xray"
	if [ "$active" = 1 ]; then
		umask 022
		report busy reload
		if /etc/init.d/xroute reload 8>&-; then
			sleep 4
			svc="$(ubus call service list '{"name":"xroute"}' || true)"
			if [ "$(echo "$svc" | jsonfilter -e '@.xroute.instances["xray-c"].running')" = true ] &&
			   [ "$(echo "$svc" | jsonfilter -e '@.xroute.instances["xray-c"].command[0]')" = "$bin/xray" ]; then
				return 0
			fi
		fi
		rm -f "$bin/xray"
		/etc/init.d/xroute reload 8>&- || true
		exit 1
	fi
}
work() {
	dir=""
	bin=/usr/libexec/xroute
	candidate="$bin/.new.$$"
	trap 'rc=$?; if [ "$rc" != 0 ]; then report failed "$stage"; fi; rm -f "$candidate"; if [ -n "$dir" ]; then rm -rf "$dir"; fi' EXIT
	trap 'exit 1' INT TERM
	trap '' HUP
	dir="$(mktemp -d /tmp/xroute-upgrade.XXXXXX)"
	cd "$dir"
	proxy=""
	if [ "$(uci -q get xroute.config.enabled)" = 1 ]; then
		port="$(uci -q get xroute.infra.http_port || echo 5334)"
		case "$port" in ''|*[!0-9]*) exit 1 ;; esac
		proxy="http://127.0.0.1:$port"
	fi
	fetch --retry 2 --retry-delay 1 --max-filesize 2097152 -o release "https://api.github.com/repos/$repo/releases/latest"
	tag="$(jsonfilter -i release -e '@.tag_name')"
	[ "$tag" = "v$version" ] || [ "$tag" = "$version" ] || exit 1
	report busy version
	if [ "$component" = plugin ]; then plugin_install; else core_install; fi
	report done done
}
report busy metadata
work </dev/null >"$state/log" 2>&1 &
