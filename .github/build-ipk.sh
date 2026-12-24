#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2023-2026 XRoute Contributors

set -o errexit
set -o pipefail

PKG_MGR="${1:-apk}"
RELEASE_TYPE="${2:-snapshot}"

export PKG_SOURCE_DATE_EPOCH="$(date "+%s")"
export SOURCE_DATE_EPOCH="$PKG_SOURCE_DATE_EPOCH"

BASE_DIR="$(cd "$(dirname "$0")"; pwd)"
PKG_DIR="$(cd "$BASE_DIR/.." && pwd)"
cd "$PKG_DIR"
case "$PKG_MGR" in apk|ipk) ;; *) echo "Expected apk or ipk" >&2; exit 2 ;; esac

function get_mk_value() {
	awk -F "$1:=" '{print $2}' "$PKG_DIR/Makefile" | xargs
}

PKG_NAME="$(get_mk_value "PKG_NAME")"

# Pre-package ucode module guard: OpenWrt ucode requires trailing ';' on `export function ... };`
if command -v python3 >/dev/null 2>&1; then
	python3 - "$PKG_DIR/root" <<'PY'
import pathlib, sys
bad = []
for p in pathlib.Path(sys.argv[1]).rglob("*.uc"):
    in_exp = False
    for i, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        if line.startswith("export function "):
            in_exp = True
        elif in_exp and line == "}":
            bad.append(f"{p}:{i}: missing trailing ';' on export function")
            in_exp = False
        elif in_exp and line == "};":
            in_exp = False
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
PY
fi
if [ "$RELEASE_TYPE" == "release" ]; then
	PKG_VERSION="$(get_mk_value "PKG_VERSION")"
	[ -n "$PKG_VERSION" ] || PKG_VERSION="$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//')"
	[ -n "$PKG_VERSION" ] || PKG_VERSION="$PKG_SOURCE_DATE_EPOCH~$(git rev-parse --short HEAD)"
else
	PKG_VERSION="$PKG_SOURCE_DATE_EPOCH~$(git rev-parse --short HEAD)"
fi

TEMP_DIR="$(mktemp -d "$BASE_DIR/.build-XXXXXXXX")"
trap 'rm -rf -- "$TEMP_DIR"' EXIT
DEPS="$(awk '/^LUCI_DEPENDS:=/{p=1;next} p && /^[[:space:]]*\+/{print substr($1,2);next} p{exit}' Makefile | xargs)"
[ -n "$DEPS" ] || { echo "Missing dependencies in Makefile" >&2; exit 1; }
IPK_DEPS="${DEPS// /, }"
TEMP_PKG_DIR="$TEMP_DIR/$PKG_NAME"
mkdir -p "$TEMP_PKG_DIR/lib/upgrade/keep.d/"
mkdir -p "$TEMP_PKG_DIR/usr/lib/lua/luci/i18n/"
mkdir -p "$TEMP_PKG_DIR/www/"
if [ "$PKG_MGR" == "apk" ]; then
	mkdir -p "$TEMP_PKG_DIR/lib/apk/packages/"
else
	mkdir -p "$TEMP_PKG_DIR/CONTROL/"
fi

python3 "$BASE_DIR/stage-package.py" "$TEMP_PKG_DIR"

cat > "$TEMP_PKG_DIR/lib/upgrade/keep.d/$PKG_NAME" <<-EOF
/etc/xroute/certs/
/etc/xroute/ruleset/
/etc/xroute/resources/direct_list.txt
/etc/xroute/resources/proxy_list.txt
EOF

for po_file in "$PKG_DIR"/po/*/xroute.po; do
	[ -f "$po_file" ] || continue
	lang="$(basename "$(dirname "$po_file")")"
	[ "$lang" = "templates" ] && continue
	case "$lang" in
		zh_Hans) lmo_lang="zh-cn" ;;
		zh_Hant) lmo_lang="zh-tw" ;;
		*) lmo_lang="$(echo "$lang" | tr 'A-Z_' 'a-z-')" ;;
	esac
	po2lmo "$po_file" "$TEMP_PKG_DIR/usr/lib/lua/luci/i18n/xroute.${lmo_lang}.lmo"
done

if [ "$PKG_MGR" == "apk" ]; then
	echo "xroute=534:xroute=534" > "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.rusers"
	echo "/etc/config/xroute" >> "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.conffiles"
	while IFS= read -r file; do
		[ -f "$TEMP_PKG_DIR/$file" ] || continue
		sum="$(sha256sum "$TEMP_PKG_DIR$file")"
		printf '%s %s\n' "$file" "${sum%% *}" >> "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.conffiles_static"
	done < "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.conffiles"
	touch "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.list"
	find "$TEMP_PKG_DIR" -type f,l -printf '/%P\n' | sort > "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.list"

	echo -e '#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="'"$PKG_NAME"'"
add_group_and_user
default_postinst || exit $?
[ -n "${IPKG_INSTROOT}" ] || { rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	killall -HUP rpcd 2>/dev/null
	exit 0
}' > "$TEMP_DIR/post-install"

	echo -e '#!/bin/sh
export PKG_UPGRADE=1
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="'"$PKG_NAME"'"
add_group_and_user
default_postinst || exit $?
[ -n "${IPKG_INSTROOT}" ] || { rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	killall -HUP rpcd 2>/dev/null
	exit 0
}' > "$TEMP_DIR/post-upgrade"

	echo -e '#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="'"$PKG_NAME"'"
default_prerm' > "$TEMP_DIR/pre-deinstall"

	apk mkpkg \
		--info "name:$PKG_NAME" \
		--info "version:$PKG_VERSION" \
		--info "description:XRoute - Modern OpenWrt transparent proxy platform for Xray-Core (ARM64/AMD64)" \
		--info "arch:noarch" \
		--info "origin:https://github.com/dazhn/xroute" \
		--info "url:https://github.com/dazhn/xroute" \
		--info "maintainer:XRoute <https://github.com/dazhn/xroute>" \
		--info "provides:" \
		--script "post-install:$TEMP_DIR/post-install" \
		--script "post-upgrade:$TEMP_DIR/post-upgrade" \
		--script "pre-deinstall:$TEMP_DIR/pre-deinstall" \
		--info "depends:libc $DEPS" \
		--files "$TEMP_PKG_DIR" \
		--output "$TEMP_DIR/${PKG_NAME}_${PKG_VERSION}.apk"

	mv "$TEMP_DIR/${PKG_NAME}_${PKG_VERSION}.apk" "$BASE_DIR/${PKG_NAME}_${PKG_VERSION}_all.apk"
else
	mkdir -p "$TEMP_PKG_DIR/CONTROL/"

	cat > "$TEMP_PKG_DIR/CONTROL/control" <<-EOF
		Package: $PKG_NAME
		Version: $PKG_VERSION
		Depends: libc, $IPK_DEPS
		Require-User: xroute=534:xroute=534
		Source: https://github.com/dazhn/xroute
		SourceName: $PKG_NAME
		Section: luci
		SourceDateEpoch: $PKG_SOURCE_DATE_EPOCH
		Maintainer: XRoute <https://github.com/dazhn/xroute>
		Architecture: all
		Installed-Size: TO-BE-FILLED-BY-IPKG-BUILD
		Description:  XRoute - Modern OpenWrt transparent proxy platform for Xray-Core (ARM64/AMD64)
	EOF
	chmod 0644 "$TEMP_PKG_DIR/CONTROL/control"

	echo -e "/etc/config/xroute" > "$TEMP_PKG_DIR/CONTROL/conffiles"

	echo -e '#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst "$0" "$@"' > "$TEMP_PKG_DIR/CONTROL/postinst"
	chmod 0755 "$TEMP_PKG_DIR/CONTROL/postinst"

	cat > "$TEMP_PKG_DIR/CONTROL/postinst-pkg" <<-'EOF'
		#!/bin/sh
		[ -n "${IPKG_INSTROOT}" ] || {
			rm -f /tmp/luci-indexcache.*
			rm -rf /tmp/luci-modulecache/
			killall -HUP rpcd 2>/dev/null
			exit 0
		}
	EOF
	chmod 0755 "$TEMP_PKG_DIR/CONTROL/postinst-pkg"

	echo -e '#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm "$0" "$@"' > "$TEMP_PKG_DIR/CONTROL/prerm"
	chmod 0755 "$TEMP_PKG_DIR/CONTROL/prerm"

	ipkg-build -m "" "$TEMP_PKG_DIR" "$TEMP_DIR"

	mv "$TEMP_DIR/${PKG_NAME}_${PKG_VERSION}_all.ipk" "$BASE_DIR/${PKG_NAME}_${PKG_VERSION}_all.ipk"
fi
