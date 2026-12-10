package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const defaultSrun71ConfigPath = "/etc/srun71/config.json"

func recommendedCoexistencePreview(campusServer string) M {
	if strings.TrimSpace(campusServer) == "" {
		campusServer = "10.1.1.1"
	}
	return M{
		"dns": M{
			"enabled":                         true,
			"campus_only":                     true,
			"servers":                         []string{},
			"campus_enabled":                  true,
			"campus_server":                   campusServer,
			"openclash_sync":                  true,
			"openclash_direct_rules":          true,
			"openclash_overwrite_sync":        true,
			"openclash_enforce_bootstrap_dns": true,
			"openclash_strip_geosite_cn":      true,
		},
		"routing": M{
			"passthrough_marks": []string{"0x162/0xffff"},
		},
	}
}

// MigrateSrun71 converts a legacy /etc/srun71/config.json into /etc/srunfusion/config.json
// without modifying or deleting the source file (kept as a cold rollback backup).
func MigrateSrun71(sourcePath, targetPath string, dryRun, openclashPreset, force bool) (M, error) {
	if strings.TrimSpace(sourcePath) == "" {
		sourcePath = defaultSrun71ConfigPath
	}
	if strings.TrimSpace(targetPath) == "" {
		targetPath = ConfigPath
	}
	srcClean := filepath.Clean(sourcePath)
	dstClean := filepath.Clean(targetPath)
	if srcClean == dstClean {
		return nil, errors.New("源配置与目标配置路径不能相同，请保留旧配置作为冷备")
	}
	if !Exists(srcClean) {
		return nil, errors.New("未找到旧版 srun71 配置文件")
	}
	if !dryRun && !force && Exists(dstClean) {
		return nil, errors.New("目标配置已存在，未覆盖（可先使用 --dry-run 预检或显式传入 --force）")
	}

	c, err := LoadConfig(srcClean)
	if err != nil {
		return nil, err
	}
	changes := []string{}
	sourceVersion := c.Version
	if c.Version != "1.0" {
		c.Version = "1.0"
		changes = append(changes, "version: "+sourceVersion+" -> 1.0")
	}
	if c.DNS == nil {
		c.DNS = M{}
	}
	if c.Routing == nil {
		c.Routing = M{}
	}

	campusServer := strings.TrimSpace(text(c.DNS, "campus_server", "10.1.1.1"))
	if campusServer == "" {
		campusServer = "10.1.1.1"
	}
	c.DNS["campus_server"] = campusServer
	if _, exists := c.DNS["campus_enabled"]; !exists {
		c.DNS["campus_enabled"] = true
	}
	if len(stringList(c.DNS["campus_domains"])) == 0 {
		c.DNS["campus_domains"] = []string{"nchu.edu.cn"}
	}

	// Clean legacy default 8.8.8.8 from dns.servers (campus WAN blocks/drops external UDP :53).
	if rawServers, exists := c.DNS["servers"]; exists {
		origServers := stringList(rawServers)
		filtered := make([]string, 0, len(origServers))
		removedPublic := false
		for _, srv := range origServers {
			if strings.TrimSpace(srv) == "8.8.8.8" {
				removedPublic = true
				continue
			}
			filtered = append(filtered, srv)
		}
		if removedPublic {
			if len(filtered) == 0 && !boolean(c.DNS, "campus_only", false) {
				filtered = []string{campusServer}
			}
			c.DNS["servers"] = filtered
			changes = append(changes, "removed legacy 8.8.8.8 from dns.servers")
		}
	}

	if openclashPreset {
		c.DNS["enabled"] = true
		c.DNS["campus_only"] = true
		c.DNS["campus_enabled"] = true
		c.DNS["servers"] = []string{}
		c.DNS["openclash_sync"] = true
		c.DNS["openclash_direct_rules"] = true
		c.DNS["openclash_overwrite_sync"] = true
		c.DNS["openclash_enforce_bootstrap_dns"] = true
		c.DNS["openclash_strip_geosite_cn"] = true
		marks := stringList(c.Routing["passthrough_marks"])
		hasOCMark := false
		for _, m := range marks {
			if strings.EqualFold(strings.TrimSpace(m), "0x162/0xffff") {
				hasOCMark = true
				break
			}
		}
		if !hasOCMark {
			marks = append(marks, "0x162/0xffff")
		}
		c.Routing["passthrough_marks"] = marks
		changes = append(changes, "applied OpenClash campus coexistence preset (campus_only + hooks + overwrite + passthrough 0x162/0xffff)")
	}

	if err := ValidateConfig(c); err != nil {
		return nil, err
	}
	if boolean(c.DNS, "enabled", false) {
		if _, _, err := dnsBody(c.DNS); err != nil {
			return nil, errors.New("迁移后 DNS 配置校验失败：" + err.Error())
		}
	}
	if boolean(c.DNS, "openclash_sync", false) || boolean(c.DNS, "openclash_overwrite_sync", false) {
		if _, _, err := openclashValidatedCampus(c.DNS); err != nil {
			return nil, errors.New("迁移后 OpenClash 校园配置校验失败：" + err.Error())
		}
	}
	if _, err := parsePassthroughMarks(c.Routing); err != nil {
		return nil, errors.New("迁移后 passthrough_marks 校验失败：" + err.Error())
	}

	if !dryRun {
		if err := SaveConfig(dstClean, c); err != nil {
			return nil, err
		}
	}

	enabledProfiles := 0
	profileIDs := make([]string, 0, len(c.Profiles))
	for _, p := range c.Profiles {
		profileIDs = append(profileIDs, p.ID)
		if p.Enabled {
			enabledProfiles++
		}
	}
	state := "migrated"
	if dryRun {
		state = "dry_run"
	}
	legacyWifiPath := filepath.Join(filepath.Dir(srcClean), "wifi.json")
	report := M{
		"state":                           state,
		"source":                          srcClean,
		"target":                          dstClean,
		"source_preserved":                true,
		"target_exists":                   Exists(dstClean),
		"credentials_hidden":              true,
		"profile_count":                   len(c.Profiles),
		"enabled_profiles":                enabledProfiles,
		"profile_ids":                     profileIDs,
		"openclash_preset":                openclashPreset,
		"legacy_wifi_config_detected":     Exists(legacyWifiPath),
		"changes":                         changes,
		"recommended_coexistence_preview": recommendedCoexistencePreview(campusServer),
		"next_steps": []string{
			"1. 运行 srunfusion doctor 核查依赖与多插件 DNS 诊断（零中断只读）",
			"2. 切流窗口执行: /etc/init.d/srun71-pppoe stop && /etc/init.d/srun71-pppoe disable && /etc/init.d/srunfusion-pppoe enable && /etc/init.d/srunfusion-pppoe start",
			"3. 保留 /etc/srun71 作为冷备；如需秒级回退: /etc/init.d/srunfusion-pppoe stop && /etc/init.d/srun71-pppoe start",
		},
	}
	return report, nil
}

func runMigrateSrun71(targetPath string, args []string) (M, error) {
	sourcePath := defaultSrun71ConfigPath
	dryRun := false
	openclashPreset := false
	force := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--source":
			if i+1 >= len(args) {
				return nil, errors.New("缺少 --source 路径参数")
			}
			i++
			sourcePath = args[i]
		case "--dry-run":
			dryRun = true
		case "--openclash-preset":
			openclashPreset = true
		case "--force":
			force = true
		default:
			return nil, errors.New("未知 migrate-srun71 参数：" + args[i])
		}
	}
	// Ensure we never silently overwrite if source was somehow removed mid-call.
	if _, err := os.Stat(sourcePath); err != nil {
		return nil, errors.New("未找到旧版 srun71 配置文件")
	}
	return MigrateSrun71(sourcePath, targetPath, dryRun, openclashPreset, force)
}
