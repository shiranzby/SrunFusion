module("luci.controller.srunfusion", package.seeall)

local fs = require "nixio.fs"
local jsonc = require "luci.jsonc"
local nixio = require "nixio"
local http = require "luci.http"
local dispatcher = require "luci.dispatcher"
local sys = require "luci.sys"
local util = require "luci.util"
local template = require "luci.template"

local config_paths = {
    pppoe = "/etc/srunfusion/config.json", wifi = "/etc/srunfusion/wifi.json"
}
local wired_services = {"srunfusion", "srun-pppoe", "srunfusion-pppoe"}
local wifi_service = "srunfusion-wifi"
local actions = {connect = "start", stop = "stop", restart = "restart"}
local wifi_fields = {"network", "interface", "ssid", "preferred_bssid", "preferred_channel",
    "portal_url", "ac_id", "resource_url", "resource_marker", "reconnect_delay",
    "failure_cooldown", "dhcp_timeout", "reconnect_enabled", "channel_strict", "allow_shared_radio",
    "ipv6_enabled", "credential_source", "credential_profile", "username", "password"}
local wifi_runtime_fields = {"preferred_bssid", "preferred_channel", "portal_url", "ac_id",
    "resource_url", "resource_marker", "reconnect_delay", "failure_cooldown", "dhcp_timeout"}
local wifi_defaults = {
    ssid = "NCHU_Wireless", portal_url = "http://10.1.88.4", ac_id = "auto",
    resource_url = "http://web.nchu.edu.cn/", preferred_channel = "",
    reconnect_delay = "3", failure_cooldown = "30", dhcp_timeout = "20",
    credential_source = "independent", credential_profile = "", connection_mode = "wifi"
}
local default_time_sources = {"ntp://10.1.1.1", "http://10.1.88.4/", "ntp://10.1.88.4"}

local function query_value(name)
    local request_uri = http.getenv("REQUEST_URI") or ""
    local query = request_uri:match("%?(.*)$") or http.getenv("QUERY_STRING") or ""
    return query:match("^" .. name .. "=([^&]*)")
        or query:match("&" .. name .. "=([^&]*)")
end

function index()
    local page = entry({"admin", "services", "srunfusion"}, call("status"), _("SrunFusion"), 60)
    page.acl_depends = {"luci-app-srunfusion"}
    entry({"admin", "services", "srunfusion", "monitor"}, call("monitor"), nil).leaf = true
    entry({"admin", "services", "srunfusion", "logs"}, call("logs"), nil).leaf = true
    entry({"admin", "services", "srunfusion", "advanced"}, call("advanced"), nil).leaf = true
    entry({"admin", "services", "srunfusion", "traffic"}, call("traffic"), nil).leaf = true
    entry({"admin", "services", "srunfusion", "action"}, post("action"), nil).leaf = true
    entry({"admin", "services", "srunfusion", "save"}, post("save"), nil).leaf = true
end

local function writable()
    local context = dispatcher.context
    if not context.authsession then return false end
    if context.authuser == "root" then return true end
    local result = util.ubus("session", "access", {
        ubus_rpc_session = context.authsession, scope = "access-group", object = "luci-app-srunfusion",
        ["function"] = "write"
    })
    return result and result.access == true
end

local function read_json(path)
    local raw = fs.readfile(path)
    local result = raw and jsonc.parse(raw)
    return type(result) == "table" and result or {}
end

local function account_profiles()
    local stored = read_json(config_paths.pppoe)
    local profiles = {}
    for _, profile in ipairs(type(stored.profiles) == "table" and stored.profiles or {}) do
        if type(profile) == "table" and type(profile.id) == "string" then
            profiles[#profiles + 1] = {
                id = profile.id,
                username = type(profile.username) == "string" and profile.username or "",
                label = type(profile.label) == "string" and profile.label or "",
                alias = type(profile.alias) == "string" and profile.alias or "",
                weight = tonumber(profile.weight) or 1,
                physical_interface = type(profile.physical_interface) == "string"
                    and profile.physical_interface or "",
                enabled = profile.enabled ~= false
            }
        end
    end
    return profiles
end

local function wireless_interfaces()
    local interfaces = {}
    local by_name = {}
    local raw = sys.exec("iw dev 2>/dev/null")
    local current
    local phy
    for line in tostring(raw or ""):gmatch("[^\r\n]+") do
        local found_phy = line:match("^%s*phy#([%w_.:%-]+)")
        if found_phy then
            phy = "phy" .. found_phy
        end
        local name = line:match("^%s*Interface%s+([%w_.:%-]+)")
        if name then
            current = {name = name, type = "", phy = phy or ""}
            interfaces[#interfaces + 1] = current
            by_name[name] = current
        else
            local kind = line:match("^%s*type%s+([%w_]+)")
            if kind and current then current.type = kind end
        end
    end
    local managed = {}
    for _, item in ipairs(interfaces) do
        if item.type == "managed" then managed[#managed + 1] = item end
    end
    return managed, interfaces, by_name
end

local function network_names(value)
    local names = {}
    if type(value) == "string" and value ~= "" then
        names[1] = value
    elseif type(value) == "table" then
        for _, item in pairs(value) do
            if type(item) == "string" and item ~= "" then names[#names + 1] = item end
        end
    end
    return names
end

local function is_dhcp_interface(item)
    return type(item) == "table" and item.proto == "dhcp"
end

local function wireless_discovery(managed, interfaces, by_name)
    local wireless_status = util.ubus("network.wireless", "status", {}) or {}
    -- LuCI can render while netifd is still starting, so configuration and runtime are reported separately.
    local interface_dump = util.ubus("network.interface", "dump", {}) or {}
    local logical = {}
    for _, item in ipairs(interface_dump.interface or interface_dump.interfaces or {}) do
        if type(item) == "table" then
            local name = item.interface or item.name
            if type(name) == "string" and name ~= "" then
                logical[name] = {
                    name = name,
                    proto = item.proto,
                    l3_device = item.l3_device or "",
                    device = item.device or "",
                    up = item.up == true
                }
            end
        end
    end

    local configured = {}
    local ap_by_radio = {}
    local function radio_key(value)
        if type(value) ~= "string" then return "" end
        if value:match("^radio(%d+)$") then return "phy" .. value:sub(6) end
        if value:match("^wifi(%d+)$") then return "phy" .. value:sub(5) end
        return value
    end
    if next(wireless_status) == nil then
        local uci_ok, uci_mod = pcall(require, "luci.model.uci")
        if uci_ok and uci_mod and uci_mod.cursor then
            local cur = uci_mod.cursor()
            local radios = {}
            cur:foreach("wireless", "wifi-device", function(s)
                local rname = s[".name"]
                if type(rname) == "string" and rname ~= "" then
                    radios[rname] = {
                        config = {
                            band = s.band or "",
                            hwmode = s.hwmode or "",
                            channel = s.channel or ""
                        },
                        interfaces = {}
                    }
                end
            end)
            cur:foreach("wireless", "wifi-iface", function(s)
                local dev = s.device
                if type(dev) == "string" and dev ~= "" then
                    radios[dev] = radios[dev] or {config = {}, interfaces = {}}
                    local disabled = s.disabled == "1" or s.disabled == 1 or s.disabled == true
                    local iface_name = s.ifname
                    if type(iface_name) ~= "string" or iface_name == "" then
                        local sec_name = s[".name"] or ""
                        if not sec_name:match("^cfg%x+$") then
                            iface_name = sec_name
                        else
                            for _, net_name in ipairs(network_names(s.network)) do
                                local item = logical[net_name]
                                if item and ((item.l3_device or "") ~= "" or (item.device or "") ~= "") then
                                    iface_name = (item.l3_device ~= "" and item.l3_device) or item.device
                                    break
                                end
                            end
                            if not iface_name or iface_name == "" then
                                iface_name = sec_name
                            end
                        end
                    end
                    radios[dev].interfaces[#radios[dev].interfaces + 1] = {
                        ifname = iface_name,
                        mode = s.mode or "",
                        ssid = s.ssid or "",
                        network = s.network,
                        disabled = disabled,
                        config = {
                            ifname = iface_name,
                            mode = s.mode or "",
                            ssid = s.ssid or "",
                            network = s.network,
                            disabled = disabled
                        }
                    }
                end
            end)
            wireless_status = radios
        end
    end
    local function add_ap(radio_name, name)
        local key = radio_key(radio_name)
        ap_by_radio[key] = ap_by_radio[key] or {}
        if name and name ~= "" then ap_by_radio[key][#ap_by_radio[key] + 1] = name end
    end
    local function add_candidate(radio_name, iface, config)
        local name = iface.ifname or iface.name or config.ifname or iface.device or config.device
        if type(name) ~= "string" or name == "" then return end
        local radio_config = type((wireless_status[radio_name] or {}).config) == "table"
            and wireless_status[radio_name].config or {}
        local band = radio_config.band or radio_config.hwmode or ""
        local band_labels = {
            ["2g"] = "2.4 GHz", ["5g"] = "5 GHz", ["6g"] = "6 GHz",
            ["11g"] = "2.4 GHz", ["11ng"] = "2.4 GHz", ["11axg"] = "2.4 GHz",
            ["11a"] = "5 GHz", ["11na"] = "5 GHz", ["11ac"] = "5 GHz", ["11axa"] = "5 GHz",
            ["11ax"] = "Wi‑Fi 6"
        }
        local candidate = {
            name = name,
            type = "managed",
            phy = (by_name[name] and by_name[name].phy) or radio_key(radio_name),
            radio = radio_name or "",
            band = band_labels[band] or band,
            channel = radio_config.channel and tostring(radio_config.channel) or "",
            ssid = config.ssid or iface.ssid or "",
            source = "config",
            configured = true,
            enabled = iface.disabled ~= true and config.disabled ~= true
        }
        local networks = network_names(config.network or iface.network)
        for _, network_name in ipairs(networks) do
            local item = logical[network_name]
            if item then
                candidate.network = candidate.network or network_name
                candidate.proto = candidate.proto or item.proto
                candidate.logical_up = candidate.logical_up or item.up
                candidate.l3_device = candidate.l3_device or item.l3_device
                candidate.device = candidate.device or item.device
                item.interface = item.interface or name
            end
        end
        for _, item in pairs(logical) do
            if not candidate.network and (item.l3_device == name or item.device == name)
                    and is_dhcp_interface(item) then
                candidate.network = item.name
                candidate.proto = item.proto
                candidate.logical_up = item.up
                candidate.l3_device = item.l3_device
                candidate.device = item.device
                item.interface = item.interface or name
            end
        end
        local runtime = by_name[name]
        candidate.runtime = runtime ~= nil
        candidate.runtime_type = runtime and runtime.type or ""
        candidate.up = runtime ~= nil and runtime.type == "managed"
        candidate.conflicts = {}
        local aps = ap_by_radio[candidate.phy] or {}
        for _, ap_name in ipairs(aps) do
            if ap_name ~= name then candidate.conflicts[#candidate.conflicts + 1] = ap_name end
        end
        configured[#configured + 1] = candidate
    end

    for radio_name, radio in pairs(wireless_status) do
        if type(radio) == "table" and type(radio.interfaces) == "table" then
            for _, iface in ipairs(radio.interfaces) do
                if type(iface) == "table" then
                    local config = type(iface.config) == "table" and iface.config or iface
                    local mode = config.mode or iface.mode
                    local name = iface.ifname or iface.name or config.ifname or iface.device or config.device
                    if mode == "ap" or mode == "ap_vlan" or mode == "ap-wds"
                            or mode == "mesh" then
                        add_ap(radio_name, name)
                    elseif (mode == "sta" or mode == "station")
                            and iface.disabled ~= true and config.disabled ~= true then
                        add_candidate(radio_name, iface, config)
                    end
                end
            end
        end
    end

    for _, candidate in ipairs(configured) do
        candidate.conflicts = ap_by_radio[candidate.phy] or {}
        local filtered = {}
        for _, name in ipairs(candidate.conflicts) do
            if name ~= candidate.name then filtered[#filtered + 1] = name end
        end
        candidate.conflicts = filtered
    end

    local choices = {}
    local seen = {}
    for _, item in ipairs(managed or {}) do
        local copy = {
            name = item.name, type = item.type, phy = item.phy or "",
            source = "runtime", configured = false, runtime = true, up = true
        }
        choices[#choices + 1] = copy
        seen[item.name] = copy
    end
    for _, candidate in ipairs(configured) do
        local item = seen[candidate.name]
        if item then
            for key, value in pairs(candidate) do item[key] = value end
            item.source = "config+runtime"
        else
            choices[#choices + 1] = candidate
            seen[candidate.name] = candidate
        end
    end

    local state = "ready"
    local reason = "已找到校园 STA、DHCP 逻辑接口和运行中的 managed 接口"
    if #configured == 0 then
        state = "no_sta"
        reason = #managed > 0
            and "检测到 managed 接口，但 OpenWrt 无线配置中没有校园 STA"
            or "尚未找到启用的校园 STA"
    else
        local ready = 0
        local has_no_dhcp = false
        local has_down = false
        local has_conflict = false
        for _, candidate in ipairs(configured) do
            if candidate.proto == "dhcp" and candidate.network then
                ready = ready + 1
            else
                has_no_dhcp = true
            end
            if not candidate.runtime or candidate.runtime_type ~= "managed" then has_down = true end
            if #candidate.conflicts > 0 then has_conflict = true end
        end
        if #configured > 1 then
            state = "multiple_matches"
            reason = "检测到多个校园 STA，请只保留一个用于认证的接口"
        elseif has_conflict then
            state = "radio_shared"
            reason = "校园 STA 与其他 AP 共用无线电，重连可能影响现有无线网络"
        elseif has_no_dhcp then
            state = "no_dhcp"
            reason = "校园 STA 尚未绑定 DHCP 逻辑接口"
        elseif has_down then
            state = "interface_down"
            reason = "校园 STA 已配置，但当前没有运行中的 managed 接口"
        elseif ready == #configured then
            state = "ready"
        end
    end

    return {
        state = state,
        reason = reason,
        candidates = choices,
        configured = configured,
        logical = logical,
        ap_by_radio = ap_by_radio,
        runtime_managed = managed or {},
        runtime_all = interfaces or {}
    }
end

local function is_wired_interface(name)
    if type(name) ~= "string" or name == "" then return false end
    local excluded = {
        "^lo$", "^ppp", "^br", "^sf_", "^snat_", "^srtm",
        "^wl", "^wlan", "^ath", "^wifi", "^soc",
        "^sit", "^tunl", "^ip6tnl", "^gre", "^gretap", "^ip6gre", "^erspan",
        "^dummy", "^ifb", "^teql", "^bond", "^ipsecdummy", "^ipsec",
        "^tun", "^tap", "^docker", "^veth"
    }
    for _, pattern in ipairs(excluded) do
        if name:match(pattern) then return false end
    end
    local base = "/sys/class/net/" .. name
    if fs.access(base .. "/wireless") or fs.access(base .. "/parent") then
        return false
    end
    local kind = fs.readfile(base .. "/type", 16)
    if kind and kind:match("^%s*(%d+)") and kind:match("^%s*(%d+)") ~= "1" then
        return false
    end
    return true
end

local function is_usb_interface(name)
    if type(name) ~= "string" or name == "" then return false end
    if name:match("^usb") or name:match("^enx") then return true end
    local sub = fs.readlink and fs.readlink("/sys/class/net/" .. name .. "/device/subsystem") or nil
    if type(sub) == "string" and (sub:match("/usb$") or sub == "usb") then
        return true
    end
    return false
end

local function wired_interface_speed(name)
    local raw = fs.readfile("/sys/class/net/" .. name .. "/speed", 32)
    local val = tonumber(raw and raw:match("^%s*(%d+)"))
    return val and val > 0 and val or nil
end

local function wired_candidates(configured)
    local result = {}
    local seen = {}
    local raw = sys.exec("ip -o link show 2>/dev/null")
    for line in tostring(raw or ""):gmatch("[^\r\n]+") do
        local name = line:match("^%s*%d+:%s*([^:]+):%s*<")
        if name then
            name = name:gsub("@.*$", "")
            if is_wired_interface(name) then
                if not seen[name] then
                    seen[name] = true
                    result[#result + 1] = name
                end
            end
        end
    end
    if configured and configured ~= "" and configured ~= "auto" and not seen[configured] then
        table.insert(result, 1, configured)
    end
    if #result == 0 and configured and configured ~= "" and configured ~= "auto" then result[1] = configured end
    table.insert(result, 1, "auto")
    return result
end

local function wired_detected()
    local detected = {}
    local details = {}
    local raw = sys.exec("ip -o link show 2>/dev/null")
    for line in tostring(raw or ""):gmatch("[^\r\n]+") do
        local name, flags = line:match("^%s*%d+:%s*([^:]+):%s*<([^>]+)>")
        if name then
            name = name:gsub("@.*$", "")
            if is_wired_interface(name) then
                local state = line:match("%sstate%s+(%S+)")
                local lower_up = flags == "LOWER_UP"
                    or flags:match("^LOWER_UP,") ~= nil
                    or flags:match(",LOWER_UP,") ~= nil
                    or flags:match(",LOWER_UP$") ~= nil
                local usb = is_usb_interface(name)
                local speed = lower_up and wired_interface_speed(name) or nil
                details[name] = {
                    name = name, carrier = lower_up, state = state or "",
                    is_usb = usb, speed = speed
                }
                if lower_up or state == "UP" then
                    detected[#detected + 1] = details[name]
                end
            end
        end
    end
    table.sort(detected, function(left, right)
        if left.carrier ~= right.carrier then return left.carrier end
        return left.name < right.name
    end)
    return detected, details
end

local function probe_wifi_channels()
    local radios = {}
    local by_phy = {}
    local by_interface = {}
    local raw = sys.exec("iw dev 2>/dev/null")
    local cur_phy
    local cur_iface
    for line in tostring(raw or ""):gmatch("[^\r\n]+") do
        local phy_id = line:match("^%s*phy#([%w_.:%-]+)")
        if phy_id then
            local phy_name = "phy" .. phy_id
            cur_phy = by_phy[phy_name]
            if not cur_phy then
                cur_phy = {phy = phy_name, interfaces = {}, bands = {}, channels = {}, channel_text = ""}
                by_phy[phy_name] = cur_phy
                radios[#radios + 1] = cur_phy
            end
            cur_iface = nil
        else
            local ifname = line:match("^%s*Interface%s+([%w_.:%-]+)")
            if ifname and cur_phy then
                cur_iface = {name = ifname, phy = cur_phy.phy, type = ""}
                cur_phy.interfaces[#cur_phy.interfaces + 1] = cur_iface
                by_interface[ifname] = cur_iface
            else
                local kind = line:match("^%s*type%s+([%w_]+)")
                if kind and cur_iface then cur_iface.type = kind end
            end
        end
    end
    for _, radio in ipairs(radios) do
        local info = sys.exec("iw phy " .. radio.phy .. " info 2>/dev/null")
        local seen_ch, seen_band = {}, {}
        for line in tostring(info or ""):gmatch("[^\r\n]+") do
            local freq, ch, rest = line:match("^%s*%*%s*(%d+)%.?%d*%s+MHz%s+%[(%d+)%](.*)$")
            if freq and ch and not (rest or ""):lower():match("%(disabled%)") then
                local ch_num = tonumber(ch)
                local freq_num = tonumber(freq)
                if ch_num and freq_num and not seen_ch[ch_num] then
                    seen_ch[ch_num] = true
                    radio.channels[#radio.channels + 1] = ch_num
                    local band = freq_num < 3000 and "2.4 GHz" or (freq_num < 5900 and "5 GHz" or "6 GHz")
                    if not seen_band[band] then
                        seen_band[band] = true
                        radio.bands[#radio.bands + 1] = band
                    end
                end
            end
        end
        local ch_strings = {}
        for _, ch_num in ipairs(radio.channels) do ch_strings[#ch_strings + 1] = tostring(ch_num) end
        radio.channel_text = table.concat(ch_strings, ", ")
    end
    return {radios = radios, by_phy = by_phy, by_interface = by_interface}
end

local function safe_interface(value)
    return type(value) == "string" and #value <= 15 and value ~= "." and value ~= ".."
        and not value:match("^%-") and value:match("^[%w_.:%-]+$")
end

local function freq_to_channel_num(value)
    local freq = tonumber(value)
    if not freq then return nil end
    local ch
    if freq == 2484 then ch = 14
    elseif freq >= 2412 and freq <= 2472 then ch = (freq - 2407) / 5
    elseif freq >= 4910 and freq <= 4980 then ch = (freq - 4000) / 5
    elseif freq >= 5000 and freq < 5925 then ch = (freq - 5000) / 5
    elseif freq == 5935 then ch = 2
    elseif freq >= 5955 and freq <= 7115 then ch = (freq - 5950) / 5 end
    if ch and ch % 1 == 0 then return ch end
    return nil
end

local function band_priority(band)
    local value = type(band) == "string" and band:lower() or ""
    if value == "2.4 ghz" or value == "2.4g" or value == "2g"
            or value == "11g" or value == "11ng" or value == "11axg" then
        return 1
    end
    if value == "5 ghz" or value == "5g"
            or value == "11a" or value == "11na" or value == "11ac" or value == "11axa" then
        return 2
    end
    if value == "6 ghz" or value == "6g" then
        return 3
    end
    return 4
end

local function iface_is_up(name)
    if not safe_interface(name) then return false end
    local flags_raw = fs.readfile("/sys/class/net/" .. name .. "/flags", 32)
    local hex = tostring(flags_raw or ""):match("0x[%da-fA-F]+")
    local num = hex and tonumber(hex)
    if num then return (math.floor(num) % 2) == 1 end
    local oper = tostring(fs.readfile("/sys/class/net/" .. name .. "/operstate", 32) or ""):match("^%s*(%S+)")
    return oper ~= nil and oper ~= "down"
end

local function probe_campus_scan_aps(all_interfaces, target_ssid, wifi_channel_caps, force_rescan)
    local ssid = type(target_ssid) == "string" and target_ssid ~= "" and target_ssid or wifi_defaults.ssid
    local by_key = {}
    local target_list = {}
    local seen_if = {}
    local concrete_phys = {}
    local caps_by_if = type(wifi_channel_caps) == "table" and wifi_channel_caps.by_interface or {}
    local caps_by_phy = type(wifi_channel_caps) == "table" and wifi_channel_caps.by_phy or {}

    local function add_target(name, phy, itype, bands)
        if type(name) ~= "string" or name == "" or seen_if[name] or not safe_interface(name) then return end
        seen_if[name] = true
        local cap_if = caps_by_if[name]
        local use_phy = (phy and phy ~= "") and phy or (cap_if and cap_if.phy or "")
        local cap_phy = use_phy ~= "" and caps_by_phy[use_phy] or nil
        local use_bands = type(bands) == "table" and #bands > 0 and bands
            or (cap_phy and type(cap_phy.bands) == "table" and cap_phy.bands or {})
        target_list[#target_list + 1] = {
            name = name,
            phy = use_phy,
            type = (itype and itype ~= "") and itype or (cap_if and cap_if.type or ""),
            band = use_bands[1] or "",
            bands = use_bands,
            is_up = iface_is_up(name)
        }
    end

    for _, radio in ipairs((type(wifi_channel_caps) == "table" and wifi_channel_caps.radios) or {}) do
        local concrete = {}
        local base_radio
        for _, iface in ipairs(radio.interfaces or {}) do
            if iface.name and iface.name ~= "" then
                if iface.name:match("^wifi%d+$") then
                    base_radio = base_radio or iface
                else
                    concrete[#concrete + 1] = iface
                end
            end
        end
        if #concrete > 0 then
            concrete_phys[radio.phy] = true
            for _, iface in ipairs(concrete) do
                add_target(iface.name, radio.phy, iface.type, radio.bands)
            end
        elseif base_radio and base_radio.name then
            add_target(base_radio.name, radio.phy, base_radio.type, radio.bands)
        end
    end
    for _, item in ipairs(all_interfaces or {}) do
        local name = type(item) == "table" and item.name or item
        local phy = type(item) == "table" and item.phy or ""
        local itype = type(item) == "table" and item.type or ""
        if type(name) == "string" and name ~= "" and not (name:match("^wifi%d+$") and concrete_phys[phy]) then
            add_target(name, phy, itype, nil)
        end
    end

    local function record(bssid, freq_val, sig_val, iface_name, phy, iface_type, source)
        if type(bssid) ~= "string" or bssid == "" then return end
        local freq = tonumber(freq_val)
        local sig = tonumber(sig_val)
        local norm_bssid = bssid:lower()
        local key = norm_bssid .. "@" .. tostring(freq or 0) .. "@" .. tostring(iface_name or "")
        local prev = by_key[key]
        local prefer_new = not prev
            or (sig and (not prev.signal_dbm or sig > prev.signal_dbm))
            or (sig == prev.signal_dbm and iface_type == "managed" and prev.iface_type ~= "managed")
        if prefer_new then
            local band = freq and (freq < 3000 and "2.4 GHz" or (freq < 5900 and "5 GHz" or "6 GHz")) or ""
            local level = (sig and sig >= -65 and "strong") or (sig and sig >= -78 and "medium") or "weak"
            by_key[key] = {
                bssid = norm_bssid,
                freq = freq,
                channel = freq and freq_to_channel_num(freq) or nil,
                band = band,
                signal_dbm = sig and math.floor(sig + 0.5) or nil,
                signal_level = level,
                interface = iface_name,
                iface_type = iface_type or "",
                phy = phy or "",
                source = source or "scan"
            }
        end
    end

    local function read_iface_scan(target)
        local name, phy, itype = target.name, target.phy, target.type
        local dump_has_entries = false
        if not name:match("^wifi%d+$") then
            local link_out = sys.exec("iw dev " .. name .. " link 2>/dev/null")
            local cur_ssid = tostring(link_out or ""):match("\n%s*SSID:%s*([^\r\n]+)")
            if cur_ssid == ssid then
                local cur_bssid = tostring(link_out):match("^Connected to%s+([%da-fA-F:]+)")
                local cur_freq = tostring(link_out):match("\n%s*freq:%s*(%d+)")
                local cur_sig = tostring(link_out):match("\n%s*signal:%s*(%-?%d+)")
                record(cur_bssid, cur_freq, cur_sig, name, phy, itype, "link")
            end
            local ctrl = fs.access("/var/run/wpa_supplicant-" .. name)
                and ("/var/run/wpa_supplicant-" .. name)
                or (fs.access("/var/run/wpa_supplicant/" .. name) and ("/var/run/wpa_supplicant/" .. name) or nil)
            if ctrl then
                local wpa_out = sys.exec("wpa_cli -p " .. ctrl .. " -i " .. name .. " scan_results 2>/dev/null")
                local idx = 0
                for line in tostring(wpa_out or ""):gmatch("[^\r\n]+") do
                    idx = idx + 1
                    if idx > 1 then
                        dump_has_entries = true
                        local bss, freq, sig, _, found_ssid = line:match("^([^\t]+)\t([^\t]+)\t([^\t]+)\t([^\t]+)\t(.*)$")
                        if found_ssid == ssid then
                            record(bss, freq, sig, name, phy, itype, "wpa")
                        end
                    end
                end
            end
        end
        local dump_out = target.is_up and sys.exec("iw dev " .. name .. " scan dump 2>/dev/null") or ""
        if dump_out and dump_out ~= "" then
            local cur_bss, cur_freq, cur_sig, cur_bss_ssid
            for line in dump_out:gmatch("[^\r\n]+") do
                local found_bss = line:match("^BSS%s+([%da-fA-F:]+)")
                if found_bss then
                    dump_has_entries = true
                    if cur_bss_ssid == ssid then
                        record(cur_bss, cur_freq, cur_sig, name, phy, itype, "dump")
                    end
                    cur_bss, cur_freq, cur_sig, cur_bss_ssid = found_bss, nil, nil, nil
                else
                    local f_val = line:match("^%s*freq:%s*(%d+)")
                    if f_val then cur_freq = f_val end
                    local s_val = line:match("^%s*signal:%s*(%-?%d+%.?%d*)%s*dBm")
                    if s_val then cur_sig = s_val end
                    local n_val = line:match("^%s*SSID:%s*(.*)$")
                    if n_val then cur_bss_ssid = n_val end
                end
            end
            if cur_bss_ssid == ssid then
                record(cur_bss, cur_freq, cur_sig, name, phy, itype, "dump")
            end
        end
        return dump_has_entries
    end

    local trigger_targets = {}
    local need_trigger = false
    for _, target in ipairs(target_list) do
        local has_entries = read_iface_scan(target)
        if target.is_up and not target.name:match("^wifi%d+$") then
            trigger_targets[#trigger_targets + 1] = target
            if not has_entries then
                need_trigger = true
            end
        end
    end

    if #trigger_targets > 0 and (force_rescan == true or need_trigger) then
        local ts_path = "/tmp/srunfusion-wifi-scan-ts"
        local ts_stat = fs.lstat(ts_path)
        local now = os.time()
        local fresh = ts_stat and type(ts_stat.mtime) == "number" and (now - ts_stat.mtime) < 120
        if force_rescan == true or not fresh then
            local cmds = {}
            for _, target in ipairs(trigger_targets) do
                local kind = tostring(target.type or ""):lower()
                local arg = kind == "ap" and " ap-force" or ""
                cmds[#cmds + 1] = "iw dev " .. target.name .. " scan trigger" .. arg .. " >/dev/null 2>&1 &"
            end
            sys.call("(" .. table.concat(cmds, " ") .. " wait; sleep 2) >/dev/null 2>&1")
            if fs.writefile then pcall(fs.writefile, ts_path, tostring(now)) end
            for _, target in ipairs(trigger_targets) do
                read_iface_scan(target)
            end
        end
    end

    local rows = {}
    for _, row in pairs(by_key) do rows[#rows + 1] = row end
    table.sort(rows, function(a, b)
        local ba, bb = band_priority(a.band), band_priority(b.band)
        if ba ~= bb then return ba < bb end
        local sa, sb = tonumber(a.signal_dbm) or -999, tonumber(b.signal_dbm) or -999
        if sa ~= sb then return sa > sb end
        local ca, cb = tonumber(a.channel) or 9999, tonumber(b.channel) or 9999
        if ca ~= cb then return ca < cb end
        return tostring(a.interface) < tostring(b.interface)
    end)

    local by_if_summary = {}
    for _, target in ipairs(target_list) do
        by_if_summary[target.name] = {
            interface = target.name,
            phy = target.phy,
            band = target.band,
            is_up = target.is_up,
            best_signal_dbm = nil,
            best_signal_level = "weak",
            channels_map = {},
            channels = {},
            ap_count = 0
        }
    end
    for _, row in ipairs(rows) do
        local entry = by_if_summary[row.interface]
        if not entry then
            entry = {
                interface = row.interface,
                phy = row.phy or "",
                band = row.band or "",
                is_up = true,
                best_signal_dbm = nil,
                best_signal_level = "weak",
                channels_map = {},
                channels = {},
                ap_count = 0
            }
            by_if_summary[row.interface] = entry
        end
        entry.ap_count = entry.ap_count + 1
        if entry.band == "" and row.band and row.band ~= "" then entry.band = row.band end
        if row.signal_dbm and (not entry.best_signal_dbm or row.signal_dbm > entry.best_signal_dbm) then
            entry.best_signal_dbm = row.signal_dbm
            entry.best_signal_level = row.signal_level or "weak"
        end
        local ch_key = tostring(row.channel or row.freq or "")
        if ch_key ~= "" then
            local cur = entry.channels_map[ch_key]
            if not cur or (row.signal_dbm and (not cur.signal_dbm or row.signal_dbm > cur.signal_dbm)) then
                entry.channels_map[ch_key] = {
                    channel = row.channel,
                    freq = row.freq,
                    band = row.band or entry.band,
                    signal_dbm = row.signal_dbm,
                    signal_level = row.signal_level or "weak"
                }
            end
        end
    end

    local summary = {}
    for _, entry in pairs(by_if_summary) do
        for _, ch in pairs(entry.channels_map) do
            entry.channels[#entry.channels + 1] = ch
        end
        entry.channels_map = nil
        table.sort(entry.channels, function(a, b)
            local sa, sb = tonumber(a.signal_dbm) or -999, tonumber(b.signal_dbm) or -999
            if sa ~= sb then return sa > sb end
            return (tonumber(a.channel) or 9999) < (tonumber(b.channel) or 9999)
        end)
        summary[#summary + 1] = entry
    end
    table.sort(summary, function(a, b)
        local ha, hb = #a.channels > 0, #b.channels > 0
        if ha ~= hb then return ha end
        local ba, bb = band_priority(a.band), band_priority(b.band)
        if ba ~= bb then return ba < bb end
        local sa, sb = tonumber(a.best_signal_dbm) or -999, tonumber(b.best_signal_dbm) or -999
        if sa ~= sb then return sa > sb end
        return tostring(a.interface) < tostring(b.interface)
    end)
    return rows, summary
end

local function probe_ssid_visibility(candidates, target_ssid)
    local ssid = type(target_ssid) == "string" and target_ssid ~= "" and target_ssid or wifi_defaults.ssid
    local visibility = {}
    for _, item in ipairs(candidates or {}) do
        local name = type(item) == "table" and item.name or item
        if type(name) == "string" and name ~= "" and not visibility[name] then
            local can_scan, scanned, best_signal = false, false, nil
            local function keep_signal(sig)
                local num = tonumber(sig)
                if num and (not best_signal or num > best_signal) then best_signal = num end
            end
            if item.runtime ~= false and safe_interface(name) then
                local link_out = sys.exec("iw dev " .. name .. " link 2>/dev/null")
                local cur_ssid = tostring(link_out or ""):match("\n%s*SSID:%s*([^\r\n]+)")
                if cur_ssid and cur_ssid == ssid then
                    can_scan, scanned = true, true
                    keep_signal(tostring(link_out):match("\n%s*signal:%s*(%-?%d+)"))
                end
                local ctrl = fs.access("/var/run/wpa_supplicant-" .. name)
                    and ("/var/run/wpa_supplicant-" .. name)
                    or (fs.access("/var/run/wpa_supplicant/" .. name) and ("/var/run/wpa_supplicant/" .. name) or nil)
                if ctrl then
                    local wpa_out = sys.exec("wpa_cli -p " .. ctrl .. " -i " .. name .. " scan_results 2>/dev/null")
                    local idx = 0
                    for line in tostring(wpa_out or ""):gmatch("[^\r\n]+") do
                        idx = idx + 1
                        if idx > 1 then
                            scanned = true
                            local _, _, sig, _, found_ssid = line:match("^([^\t]+)\t([^\t]+)\t([^\t]+)\t([^\t]+)\t(.*)$")
                            if found_ssid == ssid then
                                can_scan = true
                                keep_signal(sig)
                            end
                        end
                    end
                end
                local dump_out = sys.exec("iw dev " .. name .. " scan dump 2>/dev/null")
                if dump_out and dump_out ~= "" then
                    local cur_sig, cur_bss_ssid
                    for line in dump_out:gmatch("[^\r\n]+") do
                        if line:match("^BSS ") then
                            if cur_bss_ssid == ssid then
                                can_scan = true
                                keep_signal(cur_sig)
                            end
                            cur_sig, cur_bss_ssid = nil, nil
                        else
                            local s_val = line:match("^%s*signal:%s*(%-?%d+%.?%d*)%s*dBm")
                            if s_val then cur_sig = s_val end
                            local n_val = line:match("^%s*SSID:%s*(.*)$")
                            if n_val then
                                scanned = true
                                cur_bss_ssid = n_val
                            end
                        end
                    end
                    if cur_bss_ssid == ssid then
                        can_scan = true
                        keep_signal(cur_sig)
                    end
                end
            end
            visibility[name] = {can_scan_ssid = can_scan, signal_dbm = best_signal, scanned = scanned}
        end
    end
    return visibility
end

local function merge_radio_fallback_choices(choices, wireless_all, wifi_channel_caps, ap_by_radio)
    local merged = {}
    local seen = {}
    for _, item in ipairs(choices or {}) do
        if type(item) == "table" and item.name and item.name ~= "" then
            local copy = {}
            for k, v in pairs(item) do copy[k] = v end
            if copy.is_sta == nil then
                copy.is_sta = (copy.source ~= "saved" and copy.source ~= "radio")
            end
            merged[#merged + 1] = copy
            seen[copy.name] = copy
        end
    end
    for _, radio in ipairs((wifi_channel_caps or {}).radios or {}) do
        local concrete = {}
        local base_radio
        for _, iface in ipairs(radio.interfaces or {}) do
            if iface.name and iface.name ~= "" then
                if iface.name:match("^wifi%d+$") then
                    base_radio = base_radio or iface
                else
                    concrete[#concrete + 1] = iface
                end
            end
        end
        if #concrete > 0 then
            for _, iface in ipairs(concrete) do
                if not seen[iface.name] then
                    local is_managed = iface.type == "managed"
                    local item = {
                        name = iface.name,
                        type = iface.type or "",
                        phy = radio.phy or "",
                        band = type(radio.bands) == "table" and radio.bands[1] or "",
                        is_sta = is_managed,
                        radio_role = is_managed and "sta" or "ap",
                        ap_names = type(ap_by_radio) == "table" and ap_by_radio[radio.phy] or {},
                        runtime = true,
                        configured = false,
                        source = "radio"
                    }
                    merged[#merged + 1] = item
                    seen[iface.name] = item
                end
            end
        else
            local fallback_name = base_radio and base_radio.name or radio.phy
            if fallback_name and fallback_name ~= "" and not seen[fallback_name] then
                local item = {
                    name = fallback_name,
                    type = base_radio and base_radio.type or "",
                    phy = radio.phy or "",
                    band = type(radio.bands) == "table" and radio.bands[1] or "",
                    is_sta = false,
                    radio_role = "idle_radio",
                    runtime = base_radio ~= nil,
                    configured = false,
                    source = "radio"
                }
                merged[#merged + 1] = item
                seen[fallback_name] = item
            end
        end
    end
    for _, iface in ipairs(wireless_all or {}) do
        if type(iface) == "table" and iface.name and iface.name ~= "" and not seen[iface.name]
                and not iface.name:match("^wifi%d+$") then
            local is_managed = iface.type == "managed"
            local item = {
                name = iface.name,
                type = iface.type or "",
                phy = iface.phy or "",
                is_sta = is_managed,
                radio_role = is_managed and "sta" or "ap",
                runtime = true,
                configured = false,
                source = "radio"
            }
            merged[#merged + 1] = item
            seen[iface.name] = item
        end
    end
    return merged
end

local function rank_wireless_candidates(choices, wifi_channel_caps, target_ssid, ssid_visibility, campus_scan_aps)
    local vis = ssid_visibility or probe_ssid_visibility(choices, target_ssid)
    local by_phy = type(wifi_channel_caps) == "table" and wifi_channel_caps.by_phy or {}
    local by_iface = type(wifi_channel_caps) == "table" and wifi_channel_caps.by_interface or {}
    local phy_scan = {}
    local iface_scan = {}
    for _, ap in ipairs(campus_scan_aps or {}) do
        if ap.interface and ap.interface ~= "" then
            local cur_i = iface_scan[ap.interface]
            if not cur_i or (ap.signal_dbm and (not cur_i.signal_dbm or ap.signal_dbm > cur_i.signal_dbm)) then
                iface_scan[ap.interface] = ap
            end
        end
        if ap.phy and ap.phy ~= "" then
            local cur = phy_scan[ap.phy]
            if not cur or (ap.signal_dbm and (not cur.signal_dbm or ap.signal_dbm > cur.signal_dbm)) then
                phy_scan[ap.phy] = ap
            end
        end
    end
    local ranked = {}
    for _, item in ipairs(choices or {}) do
        if type(item) == "table" and item.name and item.name ~= "" then
            local copy = {}
            for k, v in pairs(item) do copy[k] = v end
            if copy.is_sta == nil then
                copy.is_sta = (copy.source ~= "saved" and copy.source ~= "radio")
            end
            local info = vis[copy.name] or {}
            if copy.band == nil or copy.band == "" then
                local cap_if = by_iface[copy.name]
                local cap_phy = copy.phy and by_phy[copy.phy] or (cap_if and by_phy[cap_if.phy])
                if cap_phy and type(cap_phy.bands) == "table" and cap_phy.bands[1] then
                    copy.band = cap_phy.bands[1]
                end
            end
            local can_scan = info.can_scan_ssid == true
            local sig = info.signal_dbm
            local scanned = info.scanned == true
            local matched_scan = iface_scan[copy.name] or (copy.phy and phy_scan[copy.phy])
            if matched_scan then
                can_scan = true
                scanned = true
                if not sig or (matched_scan.signal_dbm and matched_scan.signal_dbm > sig) then
                    sig = matched_scan.signal_dbm
                end
            end
            copy.can_scan_ssid = can_scan
            copy.ssid_signal_dbm = sig
            copy.scanned = scanned
            copy.recommended = false
            ranked[#ranked + 1] = copy
        end
    end
    table.sort(ranked, function(a, b)
        if (a.is_sta ~= false) ~= (b.is_sta ~= false) then
            return a.is_sta ~= false
        end
        if (a.can_scan_ssid == true) ~= (b.can_scan_ssid == true) then
            return a.can_scan_ssid == true
        end
        local ba, bb = band_priority(a.band), band_priority(b.band)
        if ba ~= bb then return ba < bb end
        local ca, cb = (type(a.conflicts) == "table" and #a.conflicts > 0), (type(b.conflicts) == "table" and #b.conflicts > 0)
        if ca ~= cb then return not ca end
        local da = (type(a.network) == "string" and a.network ~= "" and (a.proto == nil or a.proto == "dhcp"))
        local db = (type(b.network) == "string" and b.network ~= "" and (b.proto == nil or b.proto == "dhcp"))
        if da ~= db then return da end
        local sa, sb = tonumber(a.ssid_signal_dbm) or -999, tonumber(b.ssid_signal_dbm) or -999
        if sa ~= sb then return sa > sb end
        if (a.runtime == true) ~= (b.runtime == true) then return a.runtime == true end
        return tostring(a.name) < tostring(b.name)
    end)
    if ranked[1] and ranked[1].is_sta ~= false then ranked[1].recommended = true end
    return ranked, (ranked[1] and ranked[1].is_sta ~= false) and ranked[1] or nil
end

local function wireless_network_choices(discovery, saved)
    local choices = {}
    local seen = {}
    for _, candidate in ipairs((discovery or {}).configured or {}) do
        if candidate.proto == "dhcp" and type(candidate.network) == "string"
                and candidate.network ~= "" then
            choices[#choices + 1] = {
                name = candidate.network,
                device = candidate.l3_device ~= "" and candidate.l3_device or candidate.device or "",
                up = candidate.logical_up == true,
                interface = candidate.name or ""
            }
            seen[candidate.network] = true
        end
    end
    for name, item in pairs((discovery or {}).logical or {}) do
        if type(item) == "table" and item.proto == "dhcp"
                and type(name) == "string" and name ~= "" and not seen[name] then
            choices[#choices + 1] = {
                name = name,
                device = item.l3_device ~= "" and item.l3_device or item.device or "",
                up = item.up == true,
                interface = item.interface or ""
            }
            seen[name] = true
        end
    end
    table.sort(choices, function(left, right) return left.name < right.name end)
    if type(saved) == "string" and saved ~= "" and not seen[saved] then
        table.insert(choices, 1, {name = saved, device = "", up = false, source = "saved"})
    end
    return choices
end

local function validate_wireless_selection(network_name, interface_name, ssid)
    if type(network_name) ~= "string" or network_name == ""
            or type(interface_name) ~= "string" or interface_name == "" then
        return true
    end
    local managed, interfaces, by_name = wireless_interfaces()
    local discovery = wireless_discovery(managed, interfaces, by_name)
    local selected
    for _, candidate in ipairs(discovery.configured or {}) do
        if candidate.name == interface_name then
            selected = candidate
            break
        end
    end
    if selected then
        if selected.network and selected.network ~= "" and selected.network ~= network_name then
            return false, "所选 Wi-Fi 接口没有绑定到这个 DHCP 逻辑接口"
        end
        if selected.ssid and selected.ssid ~= "" and ssid ~= ""
                and selected.ssid ~= ssid then
            return false, "所选 Wi-Fi 接口的 SSID 与校园 Wi-Fi SSID 不一致"
        end
    end
    for _, candidate in ipairs(discovery.configured or {}) do
        if candidate.network == network_name and candidate.name ~= interface_name then
            return false, "这个 DHCP 逻辑接口已经绑定到另一个 Wi-Fi 接口"
        end
    end
    return true
end

local function active_services()
    local running = {}
    local reply = util.ubus("service", "list", {})
    for name, service in pairs(reply or {}) do
        for _, instance in pairs(service.instances or {}) do
            if instance.running then
                running[name] = running[name] or {}
                if tonumber(instance.pid) then running[name][tonumber(instance.pid)] = true end
            end
        end
    end
    return running
end

local function service_enabled(name)
    if not name or not fs.access("/etc/init.d/" .. name, "x") then return false end
    return sys.call("/etc/init.d/" .. name .. " enabled >/dev/null 2>&1") == 0
end

local function wired_service(running)
    local installed
    for _, name in ipairs(wired_services) do
        if fs.access("/etc/init.d/" .. name, "x") then
            if running[name] then return name end
            installed = installed or name
        end
    end
    return installed
end

local function wifi_preferences()
    local stored = read_json(config_paths.wifi)
    local preferences = {}
    for _, key in ipairs(wifi_fields) do
        if key ~= "username" and key ~= "password" then
            local value = stored[key]
            if type(value) == "number" then value = tostring(value) end
            if key == "reconnect_enabled" then
                preferences[key] = value ~= false
            elseif key == "channel_strict" then
                preferences[key] = value == true
            elseif key == "resource_url" then
                preferences[key] = type(value) == "string" and value or wifi_defaults.resource_url
            else
                preferences[key] = type(value) == "string" and value or wifi_defaults[key] or ""
            end
        end
    end
    return preferences
end

local function native_bin()
    if fs.access("/usr/bin/srunfusion", "x") then return "/usr/bin/srunfusion" end
    return nil
end

local function python_bin()
    if fs.access("/usr/bin/python3.9", "x") then return "/usr/bin/python3.9" end
    if fs.access("/usr/bin/python3", "x") then return "/usr/bin/python3" end
    return nil
end

local function run_python(verb, settings)
    -- Nixio unlinks these private descriptors immediately. Credentials travel on stdin only.
    local input = nixio.mkstemp("srunfusion-input")
    local output = nixio.mkstemp("srunfusion-output")
    if not input or not output then
        if input then input:close() end
        if output then output:close() end
        return false, "无法准备配置提交"
    end
    local payload = jsonc.stringify(settings or {})
    local pid
    if input:write(payload) == #payload and input:seek(0, "set") == 0 then
        pid = nixio.fork()
    end
    if pid == 0 then
        if nixio.dup(input, nixio.stdin) and nixio.dup(output, nixio.stdout) then
            input:close()
            output:close()
            local native = native_bin()
            if native then
                nixio.execp(native, verb)
            end
            local interpreter = python_bin()
            if interpreter then
                nixio.execp(interpreter, "-X", "utf8", "/usr/bin/srunfusion.py", verb)
            end
        end
        os.exit(127)
    end
    input:close()
    local child, reason, code
    if pid then child, reason, code = nixio.waitpid(pid) end
    output:seek(0, "set")
    local data = output:read(4096)
    output:close()
    local result = data and jsonc.parse(data)
    if child and reason == "exited" and code == 0 then return true, result end
    return false, type(result) == "table" and result.message or "配置处理失败，请检查系统日志"
end

local pppoe_runtime = "/var/run/srunfusion/"
local wireless_runtime = "/var/run/srunfusion-wifi/"
local log_limit = 500
local service_tags = {srunfusion = true, ["srun-pppoe"] = true,
    ["srunfusion-pppoe"] = true, ["srunfusion-wifi"] = true}

local function safe_profile_id(value)
    return type(value) == "string" and #value <= 10 and value:match("^[%w_]+$")
end

local function current_status(running, wired, wireless_installed)
    local pppoe = read_json(pppoe_runtime .. "status.json")
    local wireless = read_json(wireless_runtime .. "status.json")
    if not wired then
        pppoe = {state = "not_installed"}
    elseif not (running[wired] and running[wired][tonumber(pppoe.pid)]) then
        pppoe = {state = wired == "srun-pppoe" and "legacy" or (running[wired] and "waiting" or "stopped")}
    end
    if not wireless_installed then
        wireless = {state = "not_installed"}
    elseif not running[wifi_service] then
        wireless = wireless.state == "stopped" and wireless or {state = "stopped"}
    elseif not running[wifi_service][tonumber(wireless.pid)] or wireless.state == "stopped" then
        wireless = {state = "waiting"}
    end
    return pppoe, wireless
end

local function plain_replace(value, secret)
    local chunks, offset = {}, 1
    while true do
        local first, last = value:find(secret, offset, true)
        if not first then break end
        chunks[#chunks + 1] = value:sub(offset, first - 1)
        chunks[#chunks + 1] = "[隐藏]"
        offset = last + 1
    end
    if offset == 1 then return value end
    chunks[#chunks + 1] = value:sub(offset)
    return table.concat(chunks)
end

local function redact_log(value, secrets)
    local lower = value:lower()
    for _, field in ipairs({"user", "username", "password", "passwd", "secret", "token", "challenge", "cookie"}) do
        if lower:match("%f[%w]" .. field .. "%f[%W]") then return "[认证信息已隐藏]" end
    end
    -- pppd can log encoded identities and challenge responses even with hide-password.
    if lower:match("%[p?chap%s") or lower:match("%[pap%s") or lower:match("%[eap%s") then
        return "[认证信息已隐藏]"
    end
    for _, secret in ipairs(secrets) do value = plain_replace(value, secret) end
    return (value:gsub("[%z\1-\8\11\12\14-\31\127]", ""))
end

local log_months = {Jan = 1, Feb = 2, Mar = 3, Apr = 4, May = 5, Jun = 6,
    Jul = 7, Aug = 8, Sep = 9, Oct = 10, Nov = 11, Dec = 12}

local function log_time(line, now)
    local year, month, day, hour, minute, second = line:match(
        "^%[?(%d%d%d%d)%-(%d%d)%-(%d%d)[ T](%d%d):(%d%d):(%d%d)")
    if not year then
        local name
        name, day, hour, minute, second, year = line:match(
            "^%a%a%a%s+(%a%a%a)%s+(%d+)%s+(%d%d):(%d%d):(%d%d)%s+(%d%d%d%d)%s")
        if not year then
            name, day, hour, minute, second = line:match("^(%a%a%a)%s+(%d+)%s+(%d%d):(%d%d):(%d%d)%s")
        end
        month = log_months[name]
    end
    if not month then return nil end
    local parts = {year = tonumber(year) or os.date("*t", now).year, month = tonumber(month),
        day = tonumber(day), hour = tonumber(hour), min = tonumber(minute), sec = tonumber(second)}
    local stamp = os.time(parts)
    if not year and stamp and stamp > now + 86400 then
        parts.year = parts.year - 1
        stamp = os.time(parts)
    end
    return stamp
end

local function service_logs()
    local rows, meta = {}, {count = 0, system = false, pppoe = false, wifi = false, runtime = false, errors = false, undated = false}
    local now = os.time()
    local ordered = function(a, b)
        return a.at == b.at and a.order < b.order or a.at < b.at
    end
    local index, secrets, known_pids = 0, {}, {}
    local function keep(line, source, at, undated)
        index = index + 1
        rows[#rows + 1] = {line = line, source = source, at = at, order = index, undated = undated}
        if #rows >= 2 * log_limit then
            table.sort(rows, ordered)
            for i = 1, log_limit do rows[i] = rows[i + log_limit] end
            for i = 2 * log_limit, log_limit + 1, -1 do rows[i] = nil end
        end
    end
    local function read_log_tail(path, source, mark_key)
        local info = fs.lstat(path)
        if not info or info.type ~= "reg" then return end
        local stream = io.open(path, "rb")
        local size = stream and stream:seek("end")
        local first = size and math.max(0, size - 131072)
        if first and stream:seek("set", first) then
            if first > 0 then stream:read("*l") end
            local tail = stream:read(131072) or ""
            if mark_key then meta[mark_key] = true end
            for line in tail:gmatch("[^\r\n]+") do
                local at = log_time(line, now)
                keep(line, source, at or info.mtime or 0, not at)
            end
        else
            meta.errors = true
        end
        if stream then stream:close() end
    end
    local function stamp_str(mtime)
        return os.date("%Y-%m-%d %H:%M:%S", mtime or now)
    end
    local function add_secret(value)
        if type(value) == "string" and value ~= "" then secrets[#secrets + 1] = value end
    end
    local config = read_json(config_paths.pppoe)
    local wifi = read_json(config_paths.wifi)
    add_secret(wifi.username)
    add_secret(wifi.password)
    for number, profile in ipairs(type(config.profiles) == "table" and config.profiles or {}) do
        if type(profile) == "table" and safe_profile_id(profile.id) then
            add_secret(profile.username)
            add_secret(profile.password)
            local root = pppoe_runtime .. profile.id .. "/"
            local owner = read_json(root .. "owner.json")
            if owner.id == profile.id and tonumber(owner.pid) then known_pids[tonumber(owner.pid)] = true end
            read_log_tail(root .. "pppd.log", "有线 " .. number, "pppoe")
        end
    end
    if fs.dir then
        for _, dir_entry in ipairs({{dir = pppoe_runtime, src = "有线", key = "pppoe"}, {dir = wireless_runtime, src = "无线", key = "wifi"}}) do
            local list = fs.dir(dir_entry.dir)
            if list then
                for fname in list do
                    if fname:match("%.log$") then
                        read_log_tail(dir_entry.dir .. fname, dir_entry.src, dir_entry.key)
                    end
                end
            end
        end
    end
    local st_info = fs.lstat(pppoe_runtime .. "status.json")
    if st_info and st_info.type == "reg" then
        local st = read_json(pppoe_runtime .. "status.json")
        if next(st) ~= nil then
            meta.runtime = true
            local sess_parts = {}
            for _, row in ipairs(type(st.sessions) == "table" and st.sessions or {}) do
                if type(row) == "table" then
                    sess_parts[#sess_parts + 1] = tostring(row.id or "-") .. "(" .. tostring(row.interface or row.ifname or "-")
                        .. ": " .. tostring(row.state or (row.up and "up" or "down"))
                        .. (row.ipv4 and row.ipv4 ~= "" and (", IPv4=" .. row.ipv4) or "")
                        .. (row.ipv6 and row.ipv6 ~= "" and (", IPv6=" .. row.ipv6) or "") .. ")"
                end
            end
            keep(string.format("%s 有线主状态=%s 会话=[%s]", stamp_str(st_info.mtime), tostring(st.state or "-"), table.concat(sess_parts, "; ")), "运行态", st_info.mtime)
            if type(st.dns) == "table" and (st.dns.state or type(st.dns.servers) == "table") then
                local srvs
                if st.dns.campus_only == true or (type(st.dns.servers) == "table" and #st.dns.servers == 0 and st.dns.campus_enabled ~= false) then
                    srvs = "仅校内分流"
                else
                    srvs = type(st.dns.servers) == "table" and table.concat(st.dns.servers, ", ") or "-"
                end
                keep(string.format("%s DNS状态=%s 上游=[%s]", stamp_str(st_info.mtime), tostring(st.dns.state or "-"), srvs), "运行态", st_info.mtime)
            end
            if type(st.routing) == "table" and (st.routing.policy or type(st.routing.active) == "table") then
                local acts = type(st.routing.active) == "table" and table.concat(st.routing.active, ", ") or "-"
                keep(string.format("%s 路由策略=%s 负载均衡=%s 活动线路=[%s]", stamp_str(st_info.mtime),
                    tostring(st.routing.policy or "-"), tostring(st.routing.load_balance == true), acts), "运行态", st_info.mtime)
            end
        end
    end
    for _, profile in ipairs(type(config.profiles) == "table" and config.profiles or {}) do
        if type(profile) == "table" and safe_profile_id(profile.id) then
            local pd_path = pppoe_runtime .. "pd-" .. profile.id .. ".json"
            local pd_info = fs.lstat(pd_path)
            if pd_info and pd_info.type == "reg" then
                local pd = read_json(pd_path)
                if next(pd) ~= nil then
                    meta.runtime = true
                    local pref = (type(pd.prefixes) == "string" and pd.prefixes ~= "") and pd.prefixes or "无PD(使用NAT66)"
                    keep(string.format("%s IPv6链路事件=%s 接口=%s 前缀=%s", stamp_str(pd_info.mtime),
                        tostring(pd.reason or "-"), tostring(pd.interface or "-"), pref), "运行态", pd_info.mtime)
                end
            end
        end
    end
    local tm_info = fs.lstat(pppoe_runtime .. "time-status.json")
    if tm_info and tm_info.type == "reg" then
        local tm = read_json(pppoe_runtime .. "time-status.json")
        if next(tm) ~= nil then
            meta.runtime = true
            keep(string.format("%s 网络取时=%s 协议=%s 来源=%s 接口=%s", stamp_str(tm_info.mtime),
                tostring(tm.state or "-"), tostring(tm.protocol or "-"), tostring(tm.source or "-"), tostring(tm.interface or "-")), "运行态", tm_info.mtime)
        end
    end
    local ip6_info = fs.lstat(pppoe_runtime .. "ipv6-plan.json")
    if ip6_info and ip6_info.type == "reg" then
        local ip6 = read_json(pppoe_runtime .. "ipv6-plan.json")
        if next(ip6) ~= nil then
            meta.runtime = true
            keep(string.format("%s IPv6共享模式=%s 应用=%s LAN=%s", stamp_str(ip6_info.mtime),
                tostring(ip6.effective_mode or ip6.mode or "-"), tostring(ip6.apply == true), tostring(ip6.lan_interface or "-")), "运行态", ip6_info.mtime)
        end
    end
    local res_info = fs.lstat("/tmp/srunfusion-resource-cache.json")
    if res_info and res_info.type == "reg" then
        local res = read_json("/tmp/srunfusion-resource-cache.json")
        if next(res) ~= nil and res.status then
            meta.runtime = true
            keep(string.format("%s 校园资源探测=%s 接口=%s 地址=%s", stamp_str(res_info.mtime),
                tostring(res.status), tostring(res.interface or "-"), tostring(res.url or "-")), "运行态", res_info.mtime)
        end
    end
    local wf_info = fs.lstat(wireless_runtime .. "status.json")
    if wf_info and wf_info.type == "reg" then
        local wf = read_json(wireless_runtime .. "status.json")
        if next(wf) ~= nil then
            meta.wifi = true
            keep(string.format("%s 无线状态=%s 阶段=%s 接口=%s SSID=%s 信号=%s IPv4=%s", stamp_str(wf_info.mtime),
                tostring(wf.state or "-"), tostring(wf.detail or "-"), tostring(wf.interface or "-"),
                tostring(wf.ssid or "-"), tostring(wf.signal_dbm or "-"), tostring(wf.ipv4 or "-")), "无线", wf_info.mtime)
        end
    end
    table.sort(secrets, function(a, b) return #a > #b end)
    local net_tags = {odhcp6c = true, udhcpc = true, wpa_supplicant = true, netifd = true}
    local logread = io.popen("logread 2>/dev/null || printf '\\n__SRUNFUSION_LOGREAD_FAILED__\\n'", "r")
    if logread then
        meta.system = true
        for line in logread:lines() do
            if line == "__SRUNFUSION_LOGREAD_FAILED__" then
                meta.system, meta.errors = false, true
            else
                local header = line:match("%s[%a%d_]+%.[%a]+%s+(.+)$")
                local tag, pid = (header or ""):match("^([%w_-]+)%[([0-9]+)%]:")
                tag = tag or (header or ""):match("^([%w_-]+):")
                local matched = service_tags[tag] or net_tags[tag]
                    or (tag == "pppd" and known_pids[tonumber(pid)])
                if not matched and (tag == "kernel" or tag == "hostapd") and header then
                    local low_h = header:lower()
                    if not low_h:match("group key handshake") and not low_h:match("eapol%-key")
                            and (low_h:match("sf_") or low_h:match("ppp%d%d")
                            or low_h:match("link becomes") or low_h:match("link is ")
                            or low_h:match("carrier") or low_h:match("wbuf")
                            or low_h:match("ctrl%-event") or low_h:match("interface%-")) then
                        matched = true
                    end
                end
                if matched then
                    local at = log_time(line, now)
                    keep(line, "系统", at or now, not at)
                end
            end
        end
        logread:close()
    else
        meta.errors = true
    end
    table.sort(rows, ordered)
    local result = {}
    for i = math.max(1, #rows - log_limit + 1), #rows do
        local row = rows[i]
        meta.undated = meta.undated or row.undated
        result[#result + 1] = "[" .. row.source .. "] " .. redact_log(row.line, secrets)
    end
    meta.count = #result
    return table.concat(result, "\n"), meta
end

local function boot_uptime()
    local raw = fs.readfile("/proc/uptime", 80)
    return tonumber(raw and raw:match("^%d+%.?%d*"))
end

local function interface_stats(interface)
    if not safe_interface(interface) then return nil end
    local base = "/sys/class/net/" .. interface .. "/"
    local ifindex = tonumber((fs.readfile(base .. "ifindex")))
    local rx = tonumber((fs.readfile(base .. "statistics/rx_bytes")))
    local tx = tonumber((fs.readfile(base .. "statistics/tx_bytes")))
    if not ifindex or not rx or not tx or ifindex ~= tonumber((fs.readfile(base .. "ifindex"))) then return nil end
    return {ifindex = ifindex, rx = rx, tx = tx}
end

local function session_uptime(row, at, ticks_per_second)
    if not row.up then return nil end
    if tonumber(row.uptime_seconds) then return tonumber(row.uptime_seconds) end
    if not at or not ticks_per_second or not safe_profile_id(row.id) or not tonumber(row.pid) then return nil end
    local pid = tonumber(row.pid)
    if pid <= 1 or pid % 1 ~= 0 then return nil end
    local owner = read_json(pppoe_runtime .. row.id .. "/owner.json")
    if owner.id ~= row.id or tonumber(owner.pid) ~= pid then return nil end
    local start = tonumber(owner.start_ticks)
    local proc = fs.readfile("/proc/" .. pid .. "/stat", 4096)
    local suffix = (proc or ""):match("^%d+ %(.+%) (.+)$")
    if not suffix or not start then return nil end
    local field = 0
    for value in suffix:gmatch("%S+") do
        field = field + 1
        if field == 20 then
            return tonumber(value) == start and math.max(0, math.floor(at - start / ticks_per_second)) or nil
        end
    end
end

local function monitor_sessions(pppoe, traffic_at)
    local sessions = {}
    local profile_meta = {}
    local cfg = read_json(config_paths.pppoe)
    for _, prof in ipairs(type(cfg.profiles) == "table" and cfg.profiles or {}) do
        if type(prof) == "table" and type(prof.id) == "string" then
            profile_meta[prof.id] = prof
        end
    end
    -- Linux reports USER_HZ=100 for supported OpenWrt ARM and MIPS targets.
    local ticks_per_second = tonumber(sys.exec("getconf CLK_TCK 2>/dev/null")) or 100
    for _, row in ipairs(type(pppoe.sessions) == "table" and pppoe.sessions or {}) do
        if type(row) == "table" then
            local interface = row.interface or row.ifname or ""
            local ipv6_gateway = row.ipv6_gateway or ""
            local ipv6_default_route = false
            if row.up == true and safe_interface(interface) then
                local routes = sys.exec("ip -6 route show default dev " .. interface .. " 2>/dev/null")
                for line in tostring(routes or ""):gmatch("[^\r\n]+") do
                    if line:match("^default%s") then
                        ipv6_default_route = true
                        ipv6_gateway = line:match("%svia%s+([%x:%.]+)") or ipv6_gateway
                        break
                    end
                end
            end
            local meta_prof = type(row.id) == "string" and profile_meta[row.id] or nil
            local label = (row.label and row.label ~= "" and row.label)
                or (meta_prof and meta_prof.label and meta_prof.label ~= "" and meta_prof.label)
                or ("线路 " .. tostring(#sessions + 1))
            local alias = meta_prof and type(meta_prof.alias) == "string" and meta_prof.alias or ""
            local display = alias ~= "" and (label .. "（" .. alias .. "）") or label
            sessions[#sessions + 1] = {
                kind = "wired",
                display_name = display,
                state = type(row.state) == "string" and row.state
                    or (row.up == true and "authenticated" or "stopped"),
                up = row.up == true,
                pid = tonumber(row.pid),
                interface = interface,
                ipv4 = row.ipv4 or row.addr or "",
                peer = row.peer or "",
                ipv6 = row.ipv6 or "",
                ipv6_gateway = ipv6_gateway,
                ipv6_default_route = ipv6_default_route,
                ipv6_addresses = type(row.ipv6_addresses) == "table" and row.ipv6_addresses or {},
                error_code = row.error_code,
                uptime_seconds = session_uptime(row, traffic_at, ticks_per_second),
                traffic = row.up == true and interface_stats(interface) or nil
            }
        end
    end
    return sessions
end

local function probe_campus_resource(interface, url)
    if type(url) ~= "string" or url == "" then return "disabled" end
    if not safe_interface(interface) or not url:match("^https?://[A-Za-z0-9._:%-]+/?[A-Za-z0-9._~:/?#@!$&'()*+,;=%%%-%[%]]*$") then
        return "not_tested"
    end
    local cache_path = "/tmp/srunfusion-resource-cache.json"
    local now = os.time()
    local cache = read_json(cache_path)
    if type(cache.checked_at) == "number" and (now - cache.checked_at) < 30
            and cache.interface == interface and cache.url == url
            and (cache.status == "reachable" or cache.status == "unreachable") then
        return cache.status
    end
    local out = sys.exec(string.format(
        "curl --noproxy '*' --interface %s -I -sS --connect-timeout 2 --max-time 3 -o /dev/null -w '%%{http_code}' %s 2>/dev/null",
        util.shellquote(interface), util.shellquote(url)
    ))
    local code = tonumber((tostring(out or "")):match("(%d%d%d)"))
    local status = (code and code >= 200 and code < 400) and "reachable" or "unreachable"
    if fs.writefile then
        pcall(fs.writefile, cache_path, jsonc.stringify({
            checked_at = now, interface = interface, url = url, status = status
        }))
    end
    return status
end

local function wired_summary(pppoe, sessions)
    local summary = {interfaces = {}, ipv4 = {}, peers = {}, ipv6 = {}, ipv6_gateways = {},
        traffic = {rx = 0, tx = 0}, authenticated = false, ipv6_onlink = false,
        resource = type(pppoe.resource) == "string" and pppoe.resource or "not_tested"}
    local seen = {}
    local function append(field, value)
        if type(value) ~= "string" or value == "" then return end
        seen[field] = seen[field] or {}
        if not seen[field][value] then
            summary[field][#summary[field] + 1] = value
            seen[field][value] = true
        end
    end
    for _, session in ipairs(sessions) do
        if session.up then
            summary.authenticated = true
            append("interfaces", session.interface)
            append("ipv4", session.ipv4)
            append("peers", session.peer)
            append("ipv6", session.ipv6)
            if session.ipv6 == "" then
                for _, address in ipairs(session.ipv6_addresses) do append("ipv6", address) end
            end
            append("ipv6_gateways", session.ipv6_gateway)
            summary.ipv6_onlink = summary.ipv6_onlink
                or (session.ipv6_default_route and session.ipv6_gateway == "")
            if session.traffic then
                summary.traffic.rx = summary.traffic.rx + session.traffic.rx
                summary.traffic.tx = summary.traffic.tx + session.traffic.tx
            end
        end
    end
    if not summary.authenticated then
        summary.resource = "disconnected"
    elseif (summary.resource == "not_tested" or summary.resource == "") and summary.interfaces[1] then
        local cfg = read_json(config_paths.pppoe)
        local target_url = cfg.resource_url
        if target_url == nil then target_url = "http://web.nchu.edu.cn/" end
        summary.resource = probe_campus_resource(summary.interfaces[1], target_url)
    end
    return summary
end

local function trim_text(value)
    return tostring(value or ""):gsub("^%s+", ""):gsub("%s+$", "")
end

local function is_local_or_private_ip(raw)
    local ip = trim_text(raw):gsub("^%[", ""):gsub("%]$", "")
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if a then
        a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
        if not (a and b and c and d and a <= 255 and b <= 255 and c <= 255 and d <= 255) then
            return false
        end
        if a == 127 or a == 10 or a == 0 then return true end
        if a == 192 and b == 168 then return true end
        if a == 172 and b >= 16 and b <= 31 then return true end
        if a == 100 and b >= 64 and b <= 127 then return true end
        if a == 169 and b == 254 then return true end
        return false
    end
    local lower = ip:lower()
    return lower == "::1" or lower:match("^f[cd]") ~= nil or lower:match("^fe[89ab]") ~= nil
end

local function probe_openclash_coexistence(pppoe_config, dns_settings)
    local campus_server = trim_text(dns_settings and dns_settings.campus_server or "10.1.1.1")
    if campus_server == "" then campus_server = "10.1.1.1" end
    local overwrite_path = "/etc/openclash/custom/openclash_custom_overwrite.sh"
    local overwrite_body = fs.readfile(overwrite_path) or ""
    local fw_rules_path = "/etc/openclash/custom/openclash_custom_firewall_rules.sh"
    local fw_rules_body = fs.readfile(fw_rules_path) or ""
    local overwrite_synced = overwrite_body:find("# BEGIN SRUNFUSION MANAGED", 1, true) ~= nil
    local bootstrap_mitigated = (dns_settings
        and dns_settings.openclash_overwrite_sync == true
        and dns_settings.openclash_enforce_bootstrap_dns ~= false
        and overwrite_synced) or false
    local diag = {
        installed = false,
        synced = fs.access("/var/run/srunfusion/openclash.json") == true,
        overwrite_exists = fs.access(overwrite_path) == true,
        overwrite_synced = overwrite_synced,
        firewall_rules_synced = fw_rules_body:find("# BEGIN SRUNFUSION MANAGED", 1, true) ~= nil,
        bootstrap_dns_mitigated = bootstrap_mitigated,
        campus_only = dns_settings and dns_settings.campus_only == true or false,
        custom_name_policy = "",
        custom_fakeip_filter = "",
        enable_custom_clash_rules = "",
        enable_meta_sniffer = "",
        fwmark_conflicts = {},
        openclash_public_dns = {},
        dnsmasq_conflicts = {},
        turboacc_dns_caching = false,
        other_dns_plugins = {},
        warnings = {}
    }
    if fs.access("/etc/config/openclash") or fs.access("/etc/openclash/custom") then
        diag.installed = true
        local function read_oc_uci(opt)
            return trim_text(sys.exec("uci -q get openclash.config." .. opt .. " 2>/dev/null"))
        end
        diag.custom_name_policy = read_oc_uci("custom_name_policy")
        diag.custom_fakeip_filter = read_oc_uci("custom_fakeip_filter")
        diag.enable_custom_clash_rules = read_oc_uci("enable_custom_clash_rules")
        diag.enable_meta_sniffer = read_oc_uci("enable_meta_sniffer")
        if dns_settings and dns_settings.enabled and not diag.campus_only then
            diag.warnings[#diag.warnings + 1] = "检测到 OpenClash：建议勾选“仅校内域名分流”，避免 dnsmasq 与代理 DNS 抢答。"
        end
        if dns_settings and dns_settings.openclash_overwrite_sync and not diag.overwrite_exists then
            diag.warnings[#diag.warnings + 1] = "已开启终态覆写但未找到 /etc/openclash/custom/openclash_custom_overwrite.sh（已安全跳过）。"
        end
        if dns_settings and dns_settings.openclash_overwrite_sync
            and dns_settings.openclash_strip_geosite_cn and diag.enable_meta_sniffer ~= "1" then
            diag.warnings[#diag.warnings + 1] = "已勾选移除 geosite:cn，但 OpenClash 未开启 enable_meta_sniffer=1；强烈建议开启域名嗅探防止直连判定退化。"
        elseif diag.enable_meta_sniffer ~= "1" then
            diag.warnings[#diag.warnings + 1] = "建议在 OpenClash 中开启域名嗅探（enable_meta_sniffer=1）提升校内分流准确度。"
        end
        local oc_export = sys.exec("uci -q export openclash 2>/dev/null") or ""
        local in_dns_srv, srv_enabled, srv_ip = false, true, ""
        local seen_pub = {}
        local function flush_dns_srv()
            if in_dns_srv and srv_enabled and srv_ip ~= "" and srv_ip ~= campus_server
                and not is_local_or_private_ip(srv_ip) and not seen_pub[srv_ip] then
                seen_pub[srv_ip] = true
                diag.openclash_public_dns[#diag.openclash_public_dns + 1] = srv_ip
            end
            in_dns_srv, srv_enabled, srv_ip = false, true, ""
        end
        for line in oc_export:gmatch("[^\r\n]+") do
            local t = trim_text(line)
            if t:match("^config%s+") then
                flush_dns_srv()
                if t:match("^config%s+dns_servers") then
                    in_dns_srv, srv_enabled, srv_ip = true, true, ""
                end
            elseif in_dns_srv then
                local k, v = t:match("^option%s+(%S+)%s+(.+)$")
                if k and v then
                    v = trim_text(v):gsub("^['\"]", ""):gsub("['\"]$", "")
                    if k == "enabled" then
                        srv_enabled = (v ~= "0" and v:lower() ~= "false")
                    elseif k == "ip" then
                        srv_ip = v
                    end
                end
            end
        end
        flush_dns_srv()
    end
    local dnsmasq_dir = fs.dir("/tmp/dnsmasq.d")
    if dnsmasq_dir then
        local seen_conf = {}
        local files = {}
        for name in dnsmasq_dir do
            if type(name) == "string" and name ~= "srunfusion-dns.conf" and name:match("%.conf$") then
                files[#files + 1] = name
            end
        end
        table.sort(files)
        for _, name in ipairs(files) do
            local body = fs.readfile("/tmp/dnsmasq.d/" .. name) or ""
            for line in body:gmatch("[^\r\n]+") do
                local t = trim_text(line)
                if t:match("^server=") and not t:match("^server=/") then
                    local raw_val = trim_text(t:sub(8))
                    local host = raw_val:match("^([^#@%s]+)") or ""
                    if host ~= "" and host ~= campus_server and host ~= "127.0.0.1" and host ~= "::1" then
                        local entry = name .. ": " .. raw_val
                        if not seen_conf[entry] then
                            seen_conf[entry] = true
                            diag.dnsmasq_conflicts[#diag.dnsmasq_conflicts + 1] = entry
                        end
                    end
                end
            end
        end
    end
    if trim_text(sys.exec("uci -q get turboacc.config.dns_caching 2>/dev/null")) == "1" then
        diag.turboacc_dns_caching = true
    end
    local plugin_checks = {
        {name = "mosdns", key = "mosdns.config.enabled", kind = "bool"},
        {name = "shadowsocksr", key = "shadowsocksr.@global[0].global_server", kind = "nonempty"},
        {name = "passwall", key = "passwall.@global[0].enabled", kind = "bool"},
        {name = "passwall2", key = "passwall2.@global[0].enabled", kind = "bool"}
    }
    for _, check in ipairs(plugin_checks) do
        local val = trim_text(sys.exec("uci -q get " .. check.key .. " 2>/dev/null"))
        if check.kind == "bool" and (val == "1" or val:lower() == "true") then
            diag.other_dns_plugins[#diag.other_dns_plugins + 1] = check.name
        elseif check.kind == "nonempty" and val ~= "" and val ~= "nil" and val ~= "0" then
            diag.other_dns_plugins[#diag.other_dns_plugins + 1] = check.name
        end
    end
    if #diag.openclash_public_dns > 0 and not diag.bootstrap_dns_mitigated then
        diag.warnings[#diag.warnings + 1] = "检测到 openclash.@dns_servers 仍启用公网 DNS（"
            .. table.concat(diag.openclash_public_dns, ", ")
            .. "）；校园网直连易丢包，建议关闭或改用终态覆写锁定校内 DNS。"
    end
    if #diag.dnsmasq_conflicts > 0 then
        diag.warnings[#diag.warnings + 1] = "检测到其他插件在 /tmp/dnsmasq.d 写入了非校内全局上游（"
            .. table.concat(diag.dnsmasq_conflicts, "；") .. "）。"
    end
    if diag.turboacc_dns_caching then
        diag.warnings[#diag.warnings + 1] = "检测到 TurboACC DNS 缓存（pdnsd）已开启；可能写入外部公共 DNS 并与校园 DNS / OpenClash 冲突。"
    end
    if #diag.other_dns_plugins > 0 then
        diag.warnings[#diag.warnings + 1] = "检测到其他已启用的代理/DNS 插件（"
            .. table.concat(diag.other_dns_plugins, ", ") .. "）；请确认未与 OpenClash 抢占 :53 端口。"
    end
    local rules_out = sys.exec("ip -4 rule show 2>/dev/null") or ""
    for line in rules_out:gmatch("[^\r\n]+") do
        local trimmed = trim_text(line)
        local lower = trimmed:lower()
        local is_own = lower:match("^1[13][0-2]%d%d:.*fwmark%s+%S+/0x0*ff0000.*lookup%s+1[78][1-3]%d%d") ~= nil
        if not is_own then
            local val_str, mask_str = lower:match("fwmark%s+(0x[0-9a-f]+)/(0x[0-9a-f]+)")
            if not val_str then
                val_str, mask_str = lower:match("fwmark%s+(%d+)/(%d+)")
            end
            if not val_str then
                val_str = lower:match("fwmark%s+(0x[0-9a-f]+)") or lower:match("fwmark%s+(%d+)")
            end
            if val_str then
                local mask = mask_str and tonumber(mask_str) or 4294967295
                if mask and (math.floor(mask / 65536) % 256) ~= 0 then
                    diag.fwmark_conflicts[#diag.fwmark_conflicts + 1] = trimmed
                end
            end
        end
    end
    if #diag.fwmark_conflicts > 0 then
        diag.warnings[#diag.warnings + 1] = "检测到与 0x00ff0000 重叠的 fwmark 规则，请确保外部代理规则带有 /0xffff 掩码。"
    end
    return diag
end

local function monitor_snapshot(running, wired, wireless_installed, pppoe, wireless,
        physical_interface, detected_physical)
    local physical = physical_interface == "auto" and detected_physical or physical_interface
    local carrier = safe_interface(physical) and fs.readfile("/sys/class/net/" .. physical .. "/carrier")
    local traffic_at = boot_uptime()
    local wifi_net = wireless.network
    local dhcp = safe_interface(wifi_net) and util.ubus("network.interface." .. wifi_net, "status", {}) or nil
    if type(dhcp) ~= "table" or (dhcp.l3_device or dhcp.device) ~= wireless.interface then dhcp = {} end
    local sessions = monitor_sessions(pppoe, traffic_at)
    return {
        services = {
            wired = {name = wired or "", installed = wired ~= nil, running = wired ~= nil and running[wired] ~= nil},
            wireless = {name = wifi_service, installed = wireless_installed, running = running[wifi_service] ~= nil}
        },
        physical_interface = physical_interface or "",
        detected_physical = physical or "",
        carrier = tonumber(carrier or ""),
        traffic_at = traffic_at,
        pppoe = {
            state = pppoe.state or "",
            pid = tonumber(pppoe.pid),
            time = type(pppoe.time) == "table" and pppoe.time or {},
            routing = type(pppoe.routing) == "table" and pppoe.routing or {},
            dns = type(pppoe.dns) == "table" and pppoe.dns or {},
            ipv6 = type(pppoe.ipv6) == "table" and pppoe.ipv6 or {},
            sessions = sessions,
            summary = wired_summary(pppoe, sessions)
        },
        wireless = {
            state = wireless.state or "",
            detail = wireless.detail or "",
            interface = wireless.interface or "",
            network = wifi_net or "",
            ssid = wireless.ssid or "",
            bssid = wireless.bssid or "",
            frequency = wireless.frequency,
            signal_dbm = wireless.signal_dbm,
            ipv4 = wireless.ipv4 or "",
            gateway = wireless.gateway or "",
            ipv6 = wireless.ipv6 or "",
            ipv6_addresses = type(wireless.ipv6_addresses) == "table"
                and wireless.ipv6_addresses or {},
            ipv6_prefixes = type(wireless.ipv6_prefixes) == "table"
                and wireless.ipv6_prefixes or {},
            ipv6_gateway = wireless.ipv6_gateway or "",
            ipv6_default_route = wireless.ipv6_default_route == true,
            ipv6_state = wireless.ipv6_state or "unavailable",
            ipv6_share = type(wireless.ipv6_share) == "table" and wireless.ipv6_share or {},
            resource = wireless.resource or "",
            portal = wireless.state == "online" and "已认证"
                or (wireless.state == "leased" and "待认证" or ""),
            pid = tonumber(wireless.pid),
            lease_uptime_seconds = dhcp.up == true and tonumber(dhcp.uptime) or nil,
            dns = type(dhcp["dns-server"]) == "table" and dhcp["dns-server"] or {},
            traffic = wireless.bssid and wireless.bssid ~= "" and interface_stats(wireless.interface) or nil
        }
    }
end

function traffic()
    local running = active_services()
    local pppoe, wireless = current_status(running, wired_service(running), fs.access("/etc/init.d/" .. wifi_service, "x"))
    local interfaces = {}
    for _, row in ipairs(type(pppoe.sessions) == "table" and pppoe.sessions or {}) do
        if type(row) == "table" and row.up == true then
            local name = row.interface or row.ifname
            local value = interface_stats(name)
            if value then interfaces[name] = value end
        end
    end
    if wireless.bssid and wireless.bssid ~= "" then
        local value = interface_stats(wireless.interface)
        if value then interfaces[wireless.interface] = value end
    end
    http.header("Cache-Control", "no-store")
    http.prepare_content("application/json")
    http.write(jsonc.stringify({uptime = boot_uptime(), interfaces = interfaces}))
end
local function render(message, failed, draft, page, logs, logs_meta, advanced_section)
    http.prepare_content("text/html; charset=utf-8")
    local running = active_services()
    local wired = wired_service(running)
    local wireless_installed = fs.access("/etc/init.d/" .. wifi_service, "x")
    local wired_autostart = service_enabled(wired)
    local wifi_autostart = service_enabled(wifi_service)
    local pppoe, wireless = current_status(running, wired, wireless_installed)
    local pppoe_config = read_json(config_paths.pppoe)
    local time_config = type(pppoe_config.time) == "table" and pppoe_config.time or {}
    local time_sources = type(time_config.sources) == "table" and time_config.sources or {}
    local uses_default_time = #time_sources == #default_time_sources
    for index, source in ipairs(default_time_sources) do
        if time_sources[index] ~= source then uses_default_time = false end
    end
    if uses_default_time then time_sources = {} end
    local pppoe_profiles = account_profiles()
    local wifi_config = read_json(config_paths.wifi)
    local connection_policy = type(pppoe_config.connection_policy) == "table"
        and pppoe_config.connection_policy or {}
    local routing_settings = type(pppoe_config.routing) == "table" and pppoe_config.routing or {}
    local resource_url = type(pppoe_config.resource_url) == "string" and pppoe_config.resource_url or "http://web.nchu.edu.cn/"
    local preference_draft = draft and draft.preferences
    if type(preference_draft) == "table" and preference_draft.connection_policy ~= nil then
        connection_policy = {
            mode = preference_draft.connection_policy,
            aggregate = preference_draft.connection_policy_aggregate == true,
            wired_profile = preference_draft.wired_profile,
            wireless_profile = preference_draft.wireless_profile
        }
        if preference_draft.routing_policy and preference_draft.routing_policy ~= "" then
            routing_settings.policy = preference_draft.routing_policy
        end
        if preference_draft.routing_wireless_weight and preference_draft.routing_wireless_weight ~= "" then
            routing_settings.wireless_weight = tonumber(preference_draft.routing_wireless_weight) or 1
        end
        if preference_draft.routing_extra_excluded_cidrs ~= nil then
            routing_settings.extra_excluded_cidrs_text = tostring(preference_draft.routing_extra_excluded_cidrs or "")
        end
        if preference_draft.routing_passthrough_marks ~= nil then
            routing_settings.passthrough_marks_text = tostring(preference_draft.routing_passthrough_marks or "")
        end
        if preference_draft.resource_url ~= nil then
            resource_url = preference_draft.resource_url
        end
    end
    if connection_policy.mode ~= "both" then connection_policy.mode = "single" end
    connection_policy.aggregate = connection_policy.aggregate == true
    connection_policy.wired_profile = type(connection_policy.wired_profile) == "string"
        and connection_policy.wired_profile or ""
    connection_policy.wireless_profile = type(connection_policy.wireless_profile) == "string"
        and connection_policy.wireless_profile or ""
    routing_settings.policy = type(routing_settings.policy) == "string" and routing_settings.policy or "balanced"
    routing_settings.wireless_weight = tonumber(routing_settings.wireless_weight) or 1
    if routing_settings.extra_excluded_cidrs_text == nil then
        routing_settings.extra_excluded_cidrs_text = type(routing_settings.extra_excluded_cidrs) == "table"
            and table.concat(routing_settings.extra_excluded_cidrs, ", ") or ""
    end
    if routing_settings.passthrough_marks_text == nil then
        routing_settings.passthrough_marks_text = type(routing_settings.passthrough_marks) == "table"
            and table.concat(routing_settings.passthrough_marks, ", ") or ""
    end
    local ipv6_settings = type(pppoe_config.ipv6) == "table" and pppoe_config.ipv6 or {}
    if type(preference_draft) == "table" and preference_draft.ipv6_mode ~= nil then
        ipv6_settings = {
            mode = preference_draft.ipv6_mode,
            configure_lan = preference_draft.ipv6_configure_lan,
            allow_all = preference_draft.ipv6_allow_all,
            lan_interface = preference_draft.lan_interface,
            lan_uci_section = preference_draft.lan_uci_section,
            ula_prefix = preference_draft.ula_prefix,
            pd_hint = preference_draft.pd_hint,
            pd_timeout = preference_draft.pd_timeout
        }
    end
    if ipv6_settings.mode ~= "off" and ipv6_settings.mode ~= "pd"
            and ipv6_settings.mode ~= "nat66" then
        ipv6_settings.mode = "auto"
    end
    ipv6_settings.enabled = ipv6_settings.mode ~= "off"
    if ipv6_settings.configure_lan == nil then ipv6_settings.configure_lan = true end
    ipv6_settings.allow_all = ipv6_settings.allow_all == true
    ipv6_settings.lan_interface = type(ipv6_settings.lan_interface) == "string"
        and ipv6_settings.lan_interface or "br-lan"
    ipv6_settings.lan_uci_section = type(ipv6_settings.lan_uci_section) == "string"
        and ipv6_settings.lan_uci_section or "lan"
    ipv6_settings.ula_prefix = type(ipv6_settings.ula_prefix) == "string"
        and ipv6_settings.ula_prefix or "fd71:7171:1::/64"
    ipv6_settings.pd_hint = type(ipv6_settings.pd_hint) == "string"
        and ipv6_settings.pd_hint or "auto"
    ipv6_settings.pd_timeout = tonumber(ipv6_settings.pd_timeout) or 12
    local time_bootstrap_protocol = time_config.bootstrap_protocol or "srun3"
    if type(preference_draft) == "table" and preference_draft.time_sources ~= nil then
        time_sources = {}
        for source in tostring(preference_draft.time_sources):gmatch("[^\r\n]+") do
            time_sources[#time_sources + 1] = source
        end
        time_bootstrap_protocol = preference_draft.time_bootstrap_protocol
    end
    local raw_dns = type(pppoe_config.dns) == "table" and pppoe_config.dns or {}
    local dns_servers_list = type(raw_dns.servers) == "table" and raw_dns.servers or {"10.1.1.1"}
    local dns_domains_list = type(raw_dns.campus_domains) == "table" and #raw_dns.campus_domains > 0
        and raw_dns.campus_domains or {"nchu.edu.cn"}
    local dns_settings = {
        enabled = raw_dns.enabled ~= false,
        campus_only = raw_dns.campus_only == true or (type(raw_dns.servers) == "table" and #raw_dns.servers == 0 and raw_dns.campus_enabled ~= false),
        servers = table.concat(dns_servers_list, ", "),
        campus_server = type(raw_dns.campus_server) == "string" and raw_dns.campus_server ~= "" and raw_dns.campus_server or "10.1.1.1",
        campus_domains = table.concat(dns_domains_list, ", "),
        hijack_lan_dns = raw_dns.hijack_lan_dns == true,
        openclash_sync = raw_dns.openclash_sync == true,
        openclash_direct_rules = raw_dns.openclash_direct_rules ~= false,
        openclash_edu_fallback = raw_dns.openclash_edu_fallback == true,
        openclash_overwrite_sync = raw_dns.openclash_overwrite_sync == true,
        openclash_enforce_bootstrap_dns = raw_dns.openclash_enforce_bootstrap_dns ~= false,
        openclash_strip_geosite_cn = raw_dns.openclash_strip_geosite_cn == true
    }
    if type(preference_draft) == "table" and preference_draft.dns_enabled ~= nil then
        dns_settings = {
            enabled = preference_draft.dns_enabled == true,
            campus_only = preference_draft.dns_campus_only == true,
            servers = tostring(preference_draft.dns_servers or ""),
            campus_server = tostring(preference_draft.dns_campus_server or "10.1.1.1"),
            campus_domains = tostring(preference_draft.dns_campus_domains or "nchu.edu.cn"),
            hijack_lan_dns = preference_draft.dns_hijack_lan_dns == true,
            openclash_sync = preference_draft.dns_openclash_sync == true,
            openclash_direct_rules = preference_draft.dns_openclash_direct_rules == true,
            openclash_edu_fallback = preference_draft.dns_openclash_edu_fallback == true,
            openclash_overwrite_sync = preference_draft.dns_openclash_overwrite_sync == true,
            openclash_enforce_bootstrap_dns = preference_draft.dns_openclash_enforce_bootstrap_dns == true,
            openclash_strip_geosite_cn = preference_draft.dns_openclash_strip_geosite_cn == true
        }
    end
    local openclash_diag = (page or "network") == "network"
        and probe_openclash_coexistence(pppoe_config, dns_settings) or nil
    if type(preference_draft) == "table" and preference_draft.autostart_pppoe ~= nil then
        wired_autostart = preference_draft.autostart_pppoe
        wifi_autostart = preference_draft.autostart_wifi
    end
    local preferences = draft and draft.wifi or wifi_preferences()
    local configured_mode = wifi_config.connection_mode == "wifi" and "wifi"
            or (pppoe_config.connection_mode == "pppoe" and "pppoe" or "pppoe")
    local selected_wired_id = ""
    if #pppoe_profiles > 0 then
        if connection_policy.wired_profile ~= "" then
            for _, profile in ipairs(pppoe_profiles) do
                if profile.id == connection_policy.wired_profile then
                    selected_wired_id = profile.id
                    break
                end
            end
        end
        if selected_wired_id == "" then selected_wired_id = pppoe_profiles[1].id end
    end
    local wired_account = {
        profile = selected_wired_id,
        username = "",
        alias = "",
        weight = "1",
        enabled = true,
        profile_physical_interface = ""
    }
    for _, profile in ipairs(pppoe_profiles) do
        if profile.id == selected_wired_id then
            wired_account.username = profile.username or ""
            wired_account.alias = profile.alias or ""
            wired_account.weight = tostring(profile.weight or 1)
            wired_account.enabled = profile.enabled ~= false
            wired_account.profile_physical_interface = profile.physical_interface or ""
            break
        end
    end
    if draft and type(draft.wired_account) == "table" then
        for k, v in pairs(draft.wired_account) do wired_account[k] = v end
        if wired_account.autostart_pppoe ~= nil then
            wired_autostart = wired_account.autostart_pppoe == true
        end
    end
    local wifi_account = {
        profile = type(wifi_config.credential_profile) == "string"
                and wifi_config.credential_profile or "",
        source = type(wifi_config.credential_source) == "string"
                and wifi_config.credential_source or "independent",
        username = type(wifi_config.username) == "string" and wifi_config.username or "",
        wifi_network = preferences.network or "",
        wifi_interface = preferences.interface or "",
        wifi_ssid = (preferences.ssid and preferences.ssid ~= "") and preferences.ssid or wifi_defaults.ssid,
        preferred_channel = preferences.preferred_channel or "",
        channel_strict = preferences.channel_strict == true
    }
    if not (draft and type(draft.wifi_account) == "table")
            and wifi_account.source == "pppoe_profile" and wifi_account.profile ~= "" then
        wifi_account.username = ""
        for _, profile in ipairs(pppoe_profiles) do
            if profile.id == wifi_account.profile then
                wifi_account.username = profile.username
                break
            end
        end
    elseif draft and type(draft.wifi_account) == "table" then
        for k, v in pairs(draft.wifi_account) do wifi_account[k] = v end
        if wifi_account.autostart_wifi ~= nil then
            wifi_autostart = wifi_account.autostart_wifi == true
        end
    end
    local account = draft and draft.account or {
        mode = configured_mode,
        profile = configured_mode == "wifi" and wifi_account.profile or wired_account.profile,
        profile_physical_interface = wired_account.profile_physical_interface,
        source = wifi_account.source,
        username = configured_mode == "wifi" and wifi_account.username or wired_account.username,
        wifi_network = wifi_account.wifi_network,
        wifi_interface = wifi_account.wifi_interface,
        wifi_ssid = wifi_account.wifi_ssid,
        preferred_channel = wifi_account.preferred_channel,
        channel_strict = wifi_account.channel_strict
    }
    local wireless_managed, wireless_all, wireless_by_name = wireless_interfaces()
    local wireless_discovery_status = wireless_discovery(
        wireless_managed, wireless_all, wireless_by_name
    )
    local configured_physical = pppoe_config.physical_interface or ""
    local selected_physical = draft and draft.physical_interface
            or (configured_physical ~= "" and configured_physical or "auto")
    local wired_options = wired_candidates(configured_physical)
    do
        local seen_wired = {}
        for _, item in ipairs(wired_options) do seen_wired[item] = true end
        local function add_wired_option(iface)
            if type(iface) == "string" and iface ~= "" and iface ~= "auto" and not seen_wired[iface] then
                seen_wired[iface] = true
                wired_options[#wired_options + 1] = iface
            end
        end
        add_wired_option(selected_physical)
        for _, profile in ipairs(pppoe_profiles) do
            add_wired_option(profile.physical_interface)
        end
    end
    local wired_detected_interfaces, wired_details = wired_detected()
    local wifi_channel_caps = page == "network" and probe_wifi_channels()
        or {radios = {}, by_phy = {}, by_interface = {}}
    local active_wifi_ssid = (wifi_account.wifi_ssid and wifi_account.wifi_ssid ~= "")
        and wifi_account.wifi_ssid or wifi_defaults.ssid
    local force_rescan = page == "network" and query_value("rescan") == "1"
    local campus_scan_aps, campus_scan_summary = {}, {}
    if page == "network" then
        campus_scan_aps, campus_scan_summary = probe_campus_scan_aps(
            wireless_all, active_wifi_ssid, wifi_channel_caps, force_rescan
        )
    end
    local wireless_choices = wireless_discovery_status.candidates or {}
    if page == "network" then
        wireless_choices = merge_radio_fallback_choices(
            wireless_choices, wireless_all, wifi_channel_caps, wireless_discovery_status.ap_by_radio
        )
    end
    local saved_wifi_interface = wifi_account.wifi_interface or ""
    local saved_wifi_seen = false
    for _, item in ipairs(wireless_choices) do
        if item.name == saved_wifi_interface then
            saved_wifi_seen = true
            break
        end
    end
    if saved_wifi_interface ~= "" and saved_wifi_interface ~= "auto" and not saved_wifi_seen then
        wireless_choices[#wireless_choices + 1] = {
            name = saved_wifi_interface, configured = true, runtime = false, is_sta = false, source = "saved"
        }
    end
    local recommended_wireless
    wireless_choices, recommended_wireless = rank_wireless_candidates(
        wireless_choices, wifi_channel_caps, active_wifi_ssid, nil, campus_scan_aps
    )
    local wireless_networks = wireless_network_choices(
        wireless_discovery_status, wifi_account.wifi_network or ""
    )
    local monitor = page == "monitor" and monitor_snapshot(
        running, wired, wireless_installed, pppoe, wireless,
        selected_physical, wired_detected_interfaces[1] and wired_detected_interfaces[1].name or ""
    ) or nil
    template.render("srunfusion/status", {
        pppoe = pppoe, wireless = wireless, wifi = preferences,
        monitor = monitor,
        wired_service = wired,
        wireless_installed = wireless_installed, writable = writable(),
        pppoe_profiles = pppoe_profiles,
        account = account,
        wifi_account = wifi_account,
        wired_account = wired_account,
        wireless_interfaces = wireless_managed,
        wireless_interfaces_all = wireless_all,
        wireless_discovery = wireless_discovery_status,
        wireless_choices = wireless_choices,
        recommended_wireless = recommended_wireless,
        campus_scan_aps = campus_scan_aps,
        campus_scan_summary = campus_scan_summary,
        force_rescan = force_rescan,
        wireless_networks = wireless_networks,
        wifi_channel_caps = wifi_channel_caps,
        wireless_username = preference_draft and preference_draft.wireless_username
            or (type(wifi_config.username) == "string" and wifi_config.username or ""),
        wired_options = wired_options,
        wired_detected = wired_detected_interfaces,
        wired_details = wired_details,
        configured_physical = configured_physical,
        detected_physical = wired_detected_interfaces[1] and wired_detected_interfaces[1].name or "",
        connection_policy = connection_policy,
        routing_settings = routing_settings,
        resource_url = wired_account.resource_url ~= nil and wired_account.resource_url or resource_url,
        ipv6_settings = ipv6_settings,
        dns_settings = dns_settings,
        openclash_diag = openclash_diag,
        time_sources = time_sources,
        time_bootstrap_protocol = time_bootstrap_protocol,
        wired_autostart = wired_autostart,
        wifi_autostart = wifi_autostart,
        edit_wifi = draft and draft.wifi ~= nil,
        edit_pppoe = draft and draft.physical_interface ~= nil,
        physical_interface = selected_physical,
        physical_selection = selected_physical,
        message = message, failed = failed,
        page = page or "network", logs = logs or "", logs_meta = logs_meta
    })
end

local results = {
    saved = "设置已保存，下次启动连接服务时生效。",
    start = "已提交连接请求，请刷新查看链路状态。",
    restart = "已提交重连请求，请刷新查看链路状态。",
    stop = "已提交停止请求，请刷新查看结果。",
    ipv6_on_applied = "IPv6 已开启，并已重启运行中的服务使配置即时生效。",
    ipv6_off_applied = "IPv6 已关闭，已重启运行中的服务并彻底清理 IPv6 规则与 LAN 共享。",
    ipv6_on_saved = "IPv6 已开启并保存，将在下次启动连接服务时生效。",
    ipv6_off_saved = "IPv6 已关闭并已清理残留 IPv6 规则。",
}

function status()
    local page = query_value("page") or http.formvalue("page")
    if page == "monitor" then return monitor() end
    if page == "logs" then return logs() end
    if page == "advanced" then return advanced() end
    render(results[http.formvalue("result") or ""], nil, nil, "network")
end

function advanced()
    local section = query_value("advanced_section") or http.formvalue("advanced_section") or ""
    local target = dispatcher.build_url("admin", "services", "srunfusion")
    if section == "runtime" then
        target = target .. "?page=monitor"
    end
    http.redirect(target)
end

function monitor()
    render(results[http.formvalue("result") or ""], nil, nil, "monitor")
end

function logs()
    local lines, metadata = service_logs()
    render(nil, nil, nil, "logs", lines, metadata)
end

local function finish(result, page)
    local target = dispatcher.build_url("admin", "services", "srunfusion")
    local query = {}
    if page == "monitor" then
        query[#query + 1] = "page=monitor"
    elseif page == "logs" then
        query[#query + 1] = "page=logs"
    end
    if result and result ~= "" then query[#query + 1] = "result=" .. result end
    if #query > 0 then target = target .. "?" .. table.concat(query, "&") end
    http.redirect(target)
end

local function run_settings(verb, settings)
    local ok, result = run_python(verb, settings)
    if ok then return true end
    return false, result
end

local function apply_ipv6_live_change(enabled)
    local running = active_services()
    local restarted_wired = false
    local restarted_wifi = false
    local w_svc = wired_service(running)
    if w_svc and w_svc ~= "srun-pppoe" and running[w_svc]
            and fs.access("/etc/init.d/" .. w_svc, "x") then
        if sys.call("/etc/init.d/" .. w_svc .. " restart >/dev/null 2>&1") == 0 then
            restarted_wired = true
        end
    end
    if running[wifi_service] and fs.access("/etc/init.d/" .. wifi_service, "x") then
        if sys.call("/etc/init.d/" .. wifi_service .. " restart >/dev/null 2>&1") == 0 then
            restarted_wifi = true
        end
    end
    if not enabled and not restarted_wired then
        run_settings("ipv6-cleanup", nil)
    end
    if restarted_wired or restarted_wifi then
        return enabled and "ipv6_on_applied" or "ipv6_off_applied"
    end
    return enabled and "ipv6_on_saved" or "ipv6_off_saved"
end

local function set_service_autostart(service_name, enabled)
    if not service_name or not fs.access("/etc/init.d/" .. service_name, "x") then
        return true
    end
    local act = enabled and "enable" or "disable"
    if sys.call("/etc/init.d/" .. service_name .. " " .. act .. " >/dev/null 2>&1") ~= 0 then
        return false, "服务自启动设置失败，请查看系统日志"
    end
    return true
end

function save()
    if not writable() then return http.status(403, "Forbidden") end
    local mode = http.formvalue("mode")
    local raw_page = http.formvalue("page")
    local page = raw_page == "monitor" and "monitor" or "network"
    local ok, message, draft
    if mode == "account" then
        local account_mode = http.formvalue("account_mode") or "pppoe"
        local wifi_profile = http.formvalue("wifi_profile") or ""
        local account_source = wifi_profile ~= "" and "pppoe_profile"
            or (http.formvalue("account_source") or "independent")
        if account_source ~= "independent" and account_source ~= "pppoe_profile" then
            return http.status(400, "Bad account source")
        end
        local account_password = http.formvalue("account_password") or ""
        local settings
        if account_mode == "pppoe" then
            local wired_draft = {
                profile = http.formvalue("account_profile") or "",
                username = http.formvalue("account_username") or "",
                physical_interface = http.formvalue("physical_interface") or "auto",
                profile_physical_interface = http.formvalue("profile_physical_interface") or "",
                alias = http.formvalue("profile_alias") or "",
                weight = http.formvalue("profile_weight") or "1",
                enabled = (http.formvalue("wired_profile_enabled_present") == "1")
                    and (http.formvalue("profile_enabled") == "1")
                    or (http.formvalue("wired_profile_enabled_present") ~= "1"),
                resource_url = http.formvalue("wired_resource_url")
            }
            if http.formvalue("wired_autostart_present") == "1" then
                wired_draft.autostart_pppoe = (http.formvalue("autostart_pppoe") == "1")
            end
            settings = {
                profile_id = wired_draft.profile,
                username = wired_draft.username,
                password = account_password,
                physical_interface = wired_draft.physical_interface ~= ""
                    and wired_draft.physical_interface or "auto"
            }
            if http.formvalue("wired_advanced_present") == "1"
                    or http.formvalue("profile_physical_interface") ~= nil then
                settings.profile_physical_interface = wired_draft.profile_physical_interface
                if http.formvalue("profile_alias") ~= nil then
                    settings.alias = wired_draft.alias
                end
                if wired_draft.weight ~= "" then
                    settings.weight = wired_draft.weight
                end
                if http.formvalue("wired_profile_enabled_present") == "1"
                        and wired_draft.profile ~= "__new__" then
                    settings.enabled = http.formvalue("profile_enabled") == "1"
                end
                if wired_draft.resource_url ~= nil then
                    settings.resource_url = wired_draft.resource_url
                end
            end
            ok, message = run_settings("pppoe-account-save", settings)
            if not ok then
                return render(message, true, {
                    wired_account = wired_draft,
                    physical_interface = wired_draft.physical_interface
                }, page)
            end
            if http.formvalue("wired_autostart_present") == "1" then
                local auto_ok, auto_msg = set_service_autostart(
                    wired_service(active_services()), http.formvalue("autostart_pppoe") == "1"
                )
                if not auto_ok then
                    return render(auto_msg, true, {
                        wired_account = wired_draft,
                        physical_interface = wired_draft.physical_interface
                    }, page)
                end
            end
            if fs.access(config_paths.wifi) then
                local existing_pppoe = read_json(config_paths.pppoe)
                local existing_policy = type(existing_pppoe.connection_policy) == "table"
                    and existing_pppoe.connection_policy or {}
                local current_wifi = read_json(config_paths.wifi)
                if existing_policy.mode ~= "both" and current_wifi.connection_mode == "wifi" then
                    local wifi_sync = {}
                    for _, key in ipairs(wifi_fields) do
                        local value = current_wifi[key]
                        if type(value) == "number" then value = tostring(value) end
                        if key == "reconnect_enabled" then
                            wifi_sync[key] = value ~= false
                        elseif key == "channel_strict" then
                            wifi_sync[key] = value == true
                        elseif key == "resource_url" then
                            wifi_sync[key] = type(value) == "string" and value or wifi_defaults.resource_url
                        else
                            wifi_sync[key] = type(value) == "string" and value or wifi_defaults[key] or ""
                        end
                    end
                    wifi_sync.connection_mode = "pppoe"
                    run_settings("wifi-save", wifi_sync)
                end
            end
        elseif account_mode == "wifi" then
            local current = read_json(config_paths.wifi)
            local wifi_draft = {
                profile = wifi_profile,
                source = account_source,
                username = http.formvalue("account_username") or "",
                wifi_network = http.formvalue("wifi_network") or "",
                wifi_interface = http.formvalue("wifi_interface") or "",
                wifi_ssid = http.formvalue("wifi_ssid") or "",
                preferred_channel = http.formvalue("preferred_channel"),
                channel_strict = http.formvalue("channel_strict") == "1"
            }
            if http.formvalue("wifi_autostart_present") == "1" then
                wifi_draft.autostart_wifi = (http.formvalue("autostart_wifi") == "1")
            end
            if wifi_draft.wifi_ssid == "" then
                wifi_draft.wifi_ssid = wifi_defaults.ssid
            end
            if wifi_draft.source == "pppoe_profile" then
                local profile_found = false
                for _, profile in ipairs(account_profiles()) do
                    if profile.id == wifi_draft.profile and profile.enabled then
                        profile_found = true
                        break
                    end
                end
                if not profile_found then
                    return render("请选择一个已启用的有线账号配置，或改为单独填写无线账号", true, {
                        wifi_account = wifi_draft
                    }, page)
                end
            end
            if wifi_draft.wifi_interface == "auto"
                    or (wifi_draft.wifi_interface == "" and wifi_draft.wifi_network == "") then
                local wm, wa, wby = wireless_interfaces()
                local wd = wireless_discovery(wm, wa, wby)
                local wcaps = probe_wifi_channels()
                local wscan = probe_campus_scan_aps(wa, wifi_draft.wifi_ssid, wcaps, false)
                local merged = merge_radio_fallback_choices(wd.candidates, wa, wcaps, wd.ap_by_radio)
                local _, best_wifi = rank_wireless_candidates(merged, wcaps, wifi_draft.wifi_ssid, nil, wscan)
                if best_wifi and best_wifi.is_sta ~= false and best_wifi.name and best_wifi.name ~= "" then
                    wifi_draft.wifi_interface = best_wifi.name
                    if wifi_draft.wifi_network == "" and best_wifi.network and best_wifi.network ~= "" then
                        wifi_draft.wifi_network = best_wifi.network
                    end
                elseif wifi_draft.wifi_interface == "auto" then
                    wifi_draft.wifi_interface = ""
                    if wifi_draft.wifi_network == "" then
                        return render("当前未发现可用于校园认证的 Wi-Fi STA 接口，请先在「网络 → 无线」创建校园 STA 或在无线高级设置中手动选择接口", true, {
                            wifi_account = wifi_draft
                        }, page)
                    end
                end
            end
            local pair_ok, pair_message = validate_wireless_selection(
                wifi_draft.wifi_network,
                wifi_draft.wifi_interface,
                wifi_draft.wifi_ssid
            )
            if not pair_ok then
                return render(pair_message, true, {
                    wifi_account = wifi_draft
                }, page)
            end
            settings = {}
            for _, key in ipairs(wifi_fields) do
                local value = current[key]
                if type(value) == "number" then value = tostring(value) end
                if key == "reconnect_enabled" then
                    settings[key] = value ~= false
                elseif key == "channel_strict" then
                    settings[key] = value == true
                elseif key == "resource_url" then
                    settings[key] = type(value) == "string" and value or wifi_defaults.resource_url
                else
                    settings[key] = type(value) == "string" and value or wifi_defaults[key] or ""
                end
            end
            if http.formvalue("wifi_advanced_present") == "1" then
                for _, key in ipairs(wifi_runtime_fields) do
                    local value = http.formvalue(key)
                    if value ~= nil then
                        if type(value) ~= "string" or #value > 4096 then
                            return render("无线配置字段格式无效", true, {
                                wifi_account = wifi_draft
                            }, page)
                        end
                        settings[key] = value
                    end
                end
                settings.reconnect_enabled = http.formvalue("reconnect_enabled") == "1"
                settings.channel_strict = http.formvalue("channel_strict") == "1"
            elseif wifi_draft.preferred_channel ~= nil then
                settings.preferred_channel = wifi_draft.preferred_channel
                settings.channel_strict = wifi_draft.channel_strict
            end
            settings.credential_source = wifi_draft.source
            settings.credential_profile = wifi_draft.profile
            settings.connection_mode = "wifi"
            settings.network = wifi_draft.wifi_network
            settings.interface = wifi_draft.wifi_interface
            settings.ssid = wifi_draft.wifi_ssid
            if wifi_draft.source == "pppoe_profile" then
                settings.username = ""
                settings.password = ""
            else
                settings.username = wifi_draft.username
                settings.password = account_password
            end
            ok, message = run_settings("wifi-save", settings)
            if not ok then
                settings.username, settings.password = nil, nil
                return render(message, true, {
                    wifi_account = wifi_draft,
                    wifi = settings
                }, page)
            end
            if http.formvalue("wifi_autostart_present") == "1" then
                local auto_ok, auto_msg = set_service_autostart(
                    wifi_service, http.formvalue("autostart_wifi") == "1"
                )
                if not auto_ok then
                    return render(auto_msg, true, {
                        wifi_account = wifi_draft
                    }, page)
                end
            end
        else
            return http.status(400, "Bad account mode")
        end
        finish("saved", page)
    elseif mode == "ipv6_toggle" then
        local enabled = http.formvalue("ipv6_enabled") == "1"
        ok, message = run_settings("preferences-save", {ipv6_enabled = enabled})
        if ok and fs.access(config_paths.wifi) then
            local current_wifi = read_json(config_paths.wifi)
            if type(current_wifi) == "table" and next(current_wifi) ~= nil then
                current_wifi.ipv6_enabled = enabled
                run_settings("wifi-save", current_wifi)
            end
        end
        if not ok then return render(message, true, draft, page) end
        return finish(apply_ipv6_live_change(enabled), page)
    elseif mode == "preferences" then
        local existing_pppoe = read_json(config_paths.pppoe)
        local existing_ipv6 = type(existing_pppoe.ipv6) == "table" and existing_pppoe.ipv6 or {}
        local existing_time = type(existing_pppoe.time) == "table" and existing_pppoe.time or {}
        local settings = {
            connection_policy = http.formvalue("connection_policy") == "both" and "both" or "single",
            connection_policy_aggregate = http.formvalue("link_aggregation") == "1",
            routing_policy = http.formvalue("routing_policy") or "balanced",
            routing_wireless_weight = http.formvalue("routing_wireless_weight") or "1",
            wired_profile = http.formvalue("wired_profile") or "",
            ipv6_mode = http.formvalue("ipv6_mode") or existing_ipv6.mode or "auto",
            ipv6_configure_lan = http.formvalue("ipv6_configure_lan") == "1",
            ipv6_allow_all = http.formvalue("ipv6_allow_all") == "1",
            lan_interface = http.formvalue("lan_interface") or existing_ipv6.lan_interface or "br-lan",
            lan_uci_section = http.formvalue("lan_uci_section") or existing_ipv6.lan_uci_section or "lan",
            ula_prefix = http.formvalue("ula_prefix") or existing_ipv6.ula_prefix or "fd71:7171:1::/64",
            pd_hint = http.formvalue("pd_hint") or existing_ipv6.pd_hint or "auto",
            pd_timeout = http.formvalue("pd_timeout") or tostring(existing_ipv6.pd_timeout or 12)
        }
        if http.formvalue("ipv6_settings_present") == "1" then
            settings.ipv6_enabled = http.formvalue("ipv6_enabled") == "1"
        end
        if http.formvalue("resource_url") ~= nil then
            settings.resource_url = http.formvalue("resource_url") or ""
        end
        if http.formvalue("time_sources") ~= nil then
            settings.time_sources = http.formvalue("time_sources") or ""
        end
        if http.formvalue("time_bootstrap_protocol") ~= nil then
            settings.time_bootstrap_protocol = http.formvalue("time_bootstrap_protocol")
                or existing_time.bootstrap_protocol or "srun3"
        end
        if http.formvalue("routing_extra_excluded_cidrs") ~= nil then
            settings.routing_extra_excluded_cidrs = http.formvalue("routing_extra_excluded_cidrs") or ""
        end
        if http.formvalue("routing_passthrough_marks") ~= nil then
            settings.routing_passthrough_marks = http.formvalue("routing_passthrough_marks") or ""
        end
        if http.formvalue("dns_settings_present") == "1" then
            settings.dns_enabled = http.formvalue("dns_enabled") == "1"
            settings.dns_campus_only = http.formvalue("dns_campus_only") == "1"
            settings.dns_servers = http.formvalue("dns_servers") or ""
            settings.dns_campus_server = http.formvalue("dns_campus_server") or ""
            settings.dns_campus_domains = http.formvalue("dns_campus_domains") or ""
            settings.dns_hijack_lan_dns = http.formvalue("dns_hijack_lan_dns") == "1"
            settings.dns_openclash_sync = http.formvalue("dns_openclash_sync") == "1"
            settings.dns_openclash_direct_rules = http.formvalue("dns_openclash_direct_rules") == "1"
            settings.dns_openclash_edu_fallback = http.formvalue("dns_openclash_edu_fallback") == "1"
            settings.dns_openclash_overwrite_sync = http.formvalue("dns_openclash_overwrite_sync") == "1"
            settings.dns_openclash_enforce_bootstrap_dns = http.formvalue("dns_openclash_enforce_bootstrap_dns") == "1"
            settings.dns_openclash_strip_geosite_cn = http.formvalue("dns_openclash_strip_geosite_cn") == "1"
        end
        draft = {preferences = settings}
        ok, message = run_settings("preferences-save", settings)
        if ok and settings.ipv6_enabled ~= nil and fs.access(config_paths.wifi) then
            local current_wifi = read_json(config_paths.wifi)
            if type(current_wifi) == "table" and next(current_wifi) ~= nil then
                current_wifi.ipv6_enabled = settings.ipv6_enabled
                run_settings("wifi-save", current_wifi)
            end
        end
        if ok and settings.ipv6_enabled ~= nil then
            local prev_enabled = existing_ipv6.mode ~= "off"
            local prev_allow_all = existing_ipv6.allow_all == true
            if settings.ipv6_enabled ~= prev_enabled
                    or settings.ipv6_mode ~= existing_ipv6.mode
                    or settings.ipv6_allow_all ~= prev_allow_all then
                return finish(apply_ipv6_live_change(settings.ipv6_enabled), page)
            end
        end
    elseif mode == "pppoe" then
        draft = {physical_interface = http.formvalue("physical_interface") or ""}
        ok, message = run_settings("pppoe-interface-save", draft)
    elseif mode == "wifi" then
        local current = read_json(config_paths.wifi)
        local settings = {}
        for _, key in ipairs(wifi_fields) do
            local value = current[key]
            if type(value) == "number" then value = tostring(value) end
            if key == "reconnect_enabled" or key == "ipv6_enabled" then
                settings[key] = value ~= false
            elseif key == "channel_strict" or key == "allow_shared_radio" then
                settings[key] = value == true
            elseif key == "resource_url" then
                settings[key] = type(value) == "string" and value or wifi_defaults.resource_url
            else
                settings[key] = type(value) == "string" and value or wifi_defaults[key] or ""
            end
        end
        for _, key in ipairs(wifi_runtime_fields) do
            local value = http.formvalue(key)
            if value ~= nil then
                if type(value) ~= "string" or #value > 4096 then
                    return render("无线配置字段格式无效", true, nil, page)
                end
                settings[key] = value
            end
        end
        settings.reconnect_enabled = http.formvalue("reconnect_enabled") == "1"
        settings.channel_strict = http.formvalue("channel_strict") == "1"
        settings.allow_shared_radio = http.formvalue("allow_shared_radio") == "1"
        ok, message = run_settings("wifi-save", settings)
        settings.username, settings.password = nil, nil
        draft = {wifi = settings}
    else
        return http.status(400, "Bad configuration type")
    end
    if not ok then return render(message, true, draft, page) end
    finish("saved", page)
end

function action()
    if not writable() then return http.status(403, "Forbidden") end
    local mode = http.formvalue("mode")
    local raw_page = http.formvalue("page")
    local page = raw_page == "monitor" and "monitor" or "network"
    local verb = actions[http.formvalue("action") or ""]
    if (mode ~= "wifi" and mode ~= "pppoe" and mode ~= "both") or not verb then
        return http.status(400, "Bad service action")
    end
    local services = {}
    if mode == "both" then
        services[#services + 1] = {mode = "pppoe", name = wired_service(active_services())}
        services[#services + 1] = {mode = "wifi", name = wifi_service}
    else
        services[#services + 1] = {
            mode = mode,
            name = mode == "wifi" and wifi_service or wired_service(active_services())
        }
    end
    for _, item in ipairs(services) do
        if not item.name or not fs.access("/etc/init.d/" .. item.name, "x") then
            return render("连接服务未安装", true, nil, page)
        end
        if item.mode == "pppoe" and item.name == "srun-pppoe" then
            return render("当前有线服务由旧版 srun-pppoe 管理，请使用原有入口操作", true, nil, page)
        end
        if verb ~= "stop" and (item.mode == "wifi" or item.name ~= "srun-pppoe") then
            local ok, message = run_settings(item.mode == "wifi" and "wifi-check" or "pppoe-check")
            if not ok then return render(message, true, nil, page) end
            if item.mode == "wifi"
                    and sys.call("command -v iw >/dev/null") ~= 0 then
                return render("无线服务需要安装 iw", true, nil, page)
            end
        end
    end
    local started = {}
    for _, item in ipairs(services) do
        if sys.call("/etc/init.d/" .. item.name .. " " .. verb .. " >/dev/null 2>&1") ~= 0 then
            if verb ~= "stop" then
                for _, previous in ipairs(started) do
                    sys.call("/etc/init.d/" .. previous.name .. " stop >/dev/null 2>&1")
                end
            end
            return render("服务操作失败，请查看系统日志", true, nil, page)
        end
        started[#started + 1] = item
    end
    finish(verb, page)
end
