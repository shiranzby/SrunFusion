include $(TOPDIR)/rules.mk

PKG_NAME:=srunfusion
PKG_VERSION:=1.0.4
PKG_RELEASE:=1
PKG_MAINTAINER:=shiran
PKG_LICENSE:=CC-BY-NC-SA-4.0
SRUNFUSION_STANDALONE?=$(CURDIR)/../../../../dist/SrunFusion_1.0.4_linux_python.py

include $(INCLUDE_DIR)/package.mk

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	cp "$(SRUNFUSION_STANDALONE)" $(PKG_BUILD_DIR)/SrunFusion_1.0.4_linux_python.py
endef

define Build/Compile
endef

define Package/srunfusion
  SECTION:=net
  CATEGORY:=Network
  TITLE:=SrunFusion campus network client
  DEPENDS:=+python3-light +ppp +ppp-mod-pppoe +curl
  PKGARCH:=all
endef

define Package/srunfusion/description
  SrunFusion v1.0.4 campus network client for OpenWrt wired PPPoE and DHCP-based Wi-Fi.
endef

define Package/srunfusion/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/srunfusion $(1)/etc/udhcpc.user.d $(1)/usr/share/srunfusion/init.d $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/SrunFusion_1.0.4_linux_python.py $(1)/usr/bin/srunfusion.py
	$(INSTALL_DATA) ./files/etc/srunfusion/*.example.json $(1)/etc/srunfusion/
	$(INSTALL_BIN) ./files/etc/udhcpc.user.d/95-srunfusion-lease $(1)/etc/udhcpc.user.d/
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/srunfusion $(1)/lib/upgrade/keep.d/srunfusion
	$(INSTALL_BIN) ./files/usr/share/srunfusion/*.sh $(1)/usr/share/srunfusion/
	$(INSTALL_BIN) ./files/usr/share/srunfusion/firewall.include $(1)/usr/share/srunfusion/
	$(INSTALL_BIN) ./files/usr/share/srunfusion/init.d/* $(1)/usr/share/srunfusion/init.d/
endef

define Package/srunfusion/postinst
#!/bin/sh
[ "$${IPKG_NO_SCRIPT:-}" = 1 ] && exit 0
exec /bin/sh "$${IPKG_INSTROOT:-}/usr/share/srunfusion/register-services.sh" "$$@"
endef

define Package/srunfusion/prerm
#!/bin/sh
/bin/sh "$${IPKG_INSTROOT:-}/usr/share/srunfusion/unregister-services.sh" "$$@"
endef

$(eval $(call BuildPackage,srunfusion))
