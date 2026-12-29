# OpenWrt Feed Package Makefile for H2C-Enabled Routers (`h2c-homed`)
include $(TOPDIR)/rules.mk

PKG_NAME:=h2c-homed
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_MAINTAINER:=OpenH2C Foundation <maintainers@openh2c.org>
PKG_LICENSE:=MIT OR Apache-2.0
PKG_LICENSE_FILES:=LICENSE-MIT LICENSE-APACHE

include $(INCLUDE_DIR)/package.mk
include ../../lang/rust/rust-package.mk

define Package/h2c-homed
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=OpenH2C Router Personal Cloud & :9801 Web Control Panel
  URL:=https://openh2c.org
  DEPENDS:=$(RUST_ARCH_DEPENDS) +nftables +ca-bundle
endef

define Package/h2c-homed/description
  OpenH2C 24/7 router personal cloud daemon with default-deny feature firewall,
  family-isolated S3/WebDAV/NFSv3 storage, USB storage pool, SQLite vaults,
  IMAP/ESMTP mail, Opt-In RDP gateway, and :9801 router NVRAM control panel.
endef

CARGO_PKG_CONFIG_ARGS:=--bin h2c-homed

define Package/h2c-homed/conffiles
/etc/config/h2c
endef

define Package/h2c-homed/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/h2c-homed $(1)/usr/bin/h2c-homed
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/h2c-homed.init $(1)/etc/init.d/h2c-homed
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/h2c.uci $(1)/etc/config/h2c
endef

$(eval $(call RustBinPackage,h2c-homed))
$(eval $(call BuildPackage,h2c-homed))
