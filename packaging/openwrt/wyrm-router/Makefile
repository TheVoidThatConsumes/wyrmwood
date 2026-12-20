include $(TOPDIR)/rules.mk

PKG_NAME:=wyrm-router
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=Wyrm contributors
# Pure ucode/shell: one artifact for every target. The build system maps this
# to Architecture: all (.ipk) or arch:noarch (.apk).
PKGARCH:=all

include $(INCLUDE_DIR)/package.mk

# Script-only package: no compilation step, the default make would look for
# a Makefile in the build dir.
define Build/Compile
endef

define Package/wyrm-router
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Wyrmwood router enforcement agent
  DEPENDS:=+ucode +ucode-mod-fs +ucode-mod-digest +nftables +ubus +uhttpd
endef

define Package/wyrm-router/description
  A narrow ucode CGI exposing Wyrmwood's typed action contract on OpenWrt:
  nftables block/unblock, hostapd deauth via ubus, lockout guard and an
  HMAC-chained audit. Mutable state lives in RAM (/var/wyrm-router); only the
  bearer token and audit key live in flash.
endef

define Package/wyrm-router/install
	$(INSTALL_DIR) $(1)/www/cgi-bin
	$(INSTALL_BIN) ./files/www/cgi-bin/wyrm-router $(1)/www/cgi-bin/wyrm-router
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/usr/bin/wyrm-router-verify $(1)/usr/bin/wyrm-router-verify
	$(INSTALL_BIN) ./files/usr/bin/wyrm-router-token $(1)/usr/bin/wyrm-router-token
	$(INSTALL_DIR) $(1)/etc/wyrm-router
endef

define Package/wyrm-router/postinst
#!/bin/sh
# ucode is a hard dependency, so use it for random bytes instead of the
# base64/hexdump applets (absent from stripped builds).
mkdir -p /etc/wyrm-router
umask 077
[ -s /etc/wyrm-router/token ] || ucode -e 'let fs = require("fs"); let f = fs.open("/dev/urandom", "r"); let b = f.read(32); f.close(); print(b64enc(b), "\n");' > /etc/wyrm-router/token
[ -s /etc/wyrm-router/audit.key ] || ucode -e 'let fs = require("fs"); let f = fs.open("/dev/urandom", "r"); let b = f.read(32); f.close(); print(b64enc(b), "\n");' > /etc/wyrm-router/audit.key
chmod 0700 /etc/wyrm-router
chmod 0600 /etc/wyrm-router/token /etc/wyrm-router/audit.key
exit 0
endef

$(eval $(call BuildPackage,wyrm-router))
