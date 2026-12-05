include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-srunfusion
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_MAINTAINER:=shiran
PKG_LICENSE:=CC-BY-NC-SA-4.0

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-srunfusion
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI support for SrunFusion v1.0.0
  DEPENDS:=+luci-base +luci-compat +luci-lib-nixio +luci-lib-jsonc +srunfusion
  PKGARCH:=all
endef

define Build/Compile
endef

define Package/luci-app-srunfusion/install
	$(CP) ./files/usr $(1)/
endef

define Package/luci-app-srunfusion/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -f /tmp/luci-modulecache/* /var/luci-modulecache/* 2>/dev/null || :
/etc/init.d/rpcd reload >/dev/null 2>&1 || :
endef

$(eval $(call BuildPackage,luci-app-srunfusion))
