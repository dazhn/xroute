# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2022-2026 XRoute Contributors

include $(TOPDIR)/rules.mk

LUCI_TITLE:=XRoute — Modern OpenWrt transparent proxy platform for Xray-Core (ARM64/AMD64)
LUCI_PKGARCH:=all
LUCI_DEPENDS:= \
	+xray-core \
	+firewall4 \
	+kmod-nft-tproxy \
	+kmod-nft-socket \
	+rpcd-mod-ucode \
	+ucode \
	+ucode-mod-digest \
	+ucode-mod-fs \
	+ucode-mod-math \
	+ucode-mod-socket \
	+ucode-mod-ubus \
	+ucode-mod-uci \
	+jsonfilter \
	+unzip \
	+curl \
	+ca-bundle

PKG_NAME:=luci-app-xroute
PKG_VERSION:=1.1.2
USERID:=xroute=534:xroute=534

define Package/luci-app-xroute/conffiles
/etc/config/xroute
/etc/xroute/certs/
/etc/xroute/ruleset/
/etc/xroute/resources/direct_list.txt
/etc/xroute/resources/proxy_list.txt
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
