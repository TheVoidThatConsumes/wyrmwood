include $(TOPDIR)/rules.mk

PKG_NAME:=wyrm-router
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=Wyrm contributors

include $(INCLUDE_DIR)/package.mk

define Package/wyrm-router
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Wyrmwood router enforcement agent
  DEPENDS:=+ucode +ucode-mod-fs +ucode-mod-ubus +ucode-mod-digest +nftables +ubus +uhttpd
endef

define Package/wyrm-router/description
  A narrow ucode CGI exposing Wyrmwood's typed action contract on OpenWrt:
  nftables block/unblock, hostapd deauth via ubus, lockout guard and audit.
endef

define Package/wyrm-router/install
	$(INSTALL_DIR) $(1)/www/cgi-bin
	$(INSTALL_BIN) ./files/www/cgi-bin/wyrm-router $(1)/www/cgi-bin/wyrm-router
	$(INSTALL_DIR) $(1)/etc/wyrm-router
endef

define Package/wyrm-router/postinst
#!/bin/sh
[ -s /etc/wyrm-router/token ] || {
	umask 077
	head -c 32 /dev/urandom | base64 > /etc/wyrm-router/token
}
chmod 0600 /etc/wyrm-router/token
exit 0
endef

$(eval $(call BuildPackage,wyrm-router))
