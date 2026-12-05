include $(TOPDIR)/rules.mk

PKG_NAME:=virm
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_MAINTAINER:=virm

include $(INCLUDE_DIR)/package.mk

ifeq ($(ARCH),x86_64)
  ZIG_TARGET:=x86_64-linux-musl
else ifeq ($(ARCH),aarch64)
  ZIG_TARGET:=aarch64-linux-musl
else ifeq ($(ARCH),arm)
  ZIG_TARGET:=arm-linux-musleabihf
else ifeq ($(ARCH),mipsel)
  ZIG_TARGET:=mipsel-linux-musleabi
else ifeq ($(ARCH),mips)
  ZIG_TARGET:=mips-linux-musleabi
else
  ZIG_TARGET:=$(ARCH)-linux-musl
endif

# Default OpenWrt 24.10+ builds link against system libmbedtls (-Dtls=mbedtls-system).
# For a self-contained static musl binary without libmbedtls on the target,
# override ZIG_TLS_MODE:=mbedtls-static (and drop +libmbedtls from DEPENDS).
ZIG_TLS_MODE:=mbedtls-system

define Package/virm
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Web Servers/Proxies
  TITLE:=Ultra-light proxy and relay core
  DEPENDS:=+libmbedtls
endef

define Package/virm/description
  Virm is an ultra-lightweight proxy and L4 relay core written in Zig with
  deterministic memory budgets and an embedded control socket.
endef

define Build/Compile
	(cd $(PKG_BUILD_DIR) && \
		zig build \
			-Dtarget=$(ZIG_TARGET) \
			-Doptimize=ReleaseSmall \
			-Dstrip=true \
			-Dtls=$(ZIG_TLS_MODE) \
			--search-prefix $(STAGING_DIR)/usr \
			--prefix $(PKG_INSTALL_DIR)/usr)
endef

define Package/virm/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/virm $(1)/usr/bin/virm
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./virm.init $(1)/etc/init.d/virm
	$(INSTALL_DIR) $(1)/etc/virm
endef

$(eval $(call BuildPackage,virm))
