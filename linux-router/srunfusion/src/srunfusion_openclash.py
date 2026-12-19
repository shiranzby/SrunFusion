"""Opt-in, journaled, rollback-safe OpenClash/Mihomo campus coexistence sync.

Only touches OpenClash custom files and UCI keys when explicitly enabled via
dns.openclash_sync=true AND OpenClash is installed on the router. Never edits
/etc/init.d/openclash or restarts OpenClash silently.
"""
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess

BEGIN_MARKER = "# BEGIN SRUNFUSION MANAGED"
END_MARKER = "# END SRUNFUSION MANAGED"
DEFAULT_CUSTOM_DIR = "/etc/openclash/custom"

_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_POLICY_KEY_RE = re.compile(r"^\s*['\"]?([^'\":#\s]+)['\"]?\s*:")
_RULES_HDR_RE = re.compile(r"^rules:\s*(?:#.*)?$")
_TOP_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+\s*:")
_RULE_ITEM_RE = re.compile(r"^(\s*)-\s*(.+?)\s*$")
_FWMARK_RE = re.compile(r"fwmark\s+(0x[0-9a-f]+|[0-9]+)(?:/(0x[0-9a-f]+|[0-9]+))?", re.I)
_OWN_FWMARK_RE = re.compile(
    r"^(11[0-2][0-9]{2}|13[0-2][0-9]{2}):.*\bfwmark\s+(?:0x[0-9a-f]+|[0-9]+)/0x0*ff0000\b"
    r".*\blookup\s+(17[1-3][0-9]{2}|18[1-3][0-9]{2})\b",
    re.I,
)
_OVERWRITE_RUBY_RE = re.compile(r"(?:ruby\.sh|ruby_edit|ruby_delete|write_ruby_part)")
_TOP_EXIT_RE = re.compile(r"^exit(?:\s+([0-9]+))?(?:\s*#.*)?$")
_TOP_EXIT0_RE = re.compile(r"^exit\s+0(?:\s*#.*)?$")


def _validated_campus(options):
    server = str(ipaddress.ip_address((options.get("campus_server") or "10.1.1.1").strip()))
    raw_domains = options.get("campus_domains") or ["nchu.edu.cn"]
    if not isinstance(raw_domains, list) or not raw_domains:
        raise ValueError("Configure at least one campus DNS domain")
    domains = []
    seen = set()
    for domain in raw_domains:
        if not isinstance(domain, str):
            raise ValueError("Invalid campus DNS domain")
        cleaned = domain.strip().strip(".").lower()
        if not _DOMAIN_RE.fullmatch(cleaned):
            raise ValueError("Invalid campus DNS domain")
        if cleaned not in seen:
            seen.add(cleaned)
            domains.append(cleaned)
    return server, domains


def strip_managed_block(content):
    """Strip SrunFusion managed block; fail closed on malformed/duplicate markers."""
    normalized = content.replace("\r\n", "\n")
    if not normalized:
        return "", False
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    out = []
    in_block = False
    had_block = False
    for line in lines:
        trimmed = line.strip()
        if trimmed == BEGIN_MARKER:
            if in_block:
                raise ValueError("malformed SrunFusion managed block: nested begin marker")
            if had_block:
                raise ValueError("malformed SrunFusion managed block: duplicate managed block")
            in_block = True
            had_block = True
            continue
        if trimmed == END_MARKER:
            if not in_block:
                raise ValueError("malformed SrunFusion managed block: unexpected end marker")
            in_block = False
            continue
        if not in_block:
            out.append(line)
    if in_block:
        raise ValueError("malformed SrunFusion managed block: missing end marker")
    if not out:
        return "", had_block
    return "\n".join(out) + "\n", had_block


def render_name_policy(existing, domains, campus_server, edu_fallback=False):
    cleaned, _ = strip_managed_block(existing)
    existing_keys = set()
    for line in cleaned.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        match = _POLICY_KEY_RE.match(line)
        if match:
            existing_keys.add(match.group(1).lower())
    candidates = [
        ("*.lan", "127.0.0.1:53"),
        ("*.local", "127.0.0.1:53"),
    ]
    for domain in domains:
        candidates.append(("+." + domain, campus_server))
    if edu_fallback:
        candidates.append(("+.edu.cn", campus_server))
    seen = set()
    managed = []
    for key, value in candidates:
        low = key.lower()
        if low in seen or low in existing_keys:
            continue
        seen.add(low)
        managed.append("'%s': '%s'" % (key, value))
    if not managed:
        return cleaned
    block = BEGIN_MARKER + "\n" + "\n".join(managed) + "\n" + END_MARKER + "\n"
    if not cleaned:
        return block
    if not cleaned.endswith("\n"):
        cleaned += "\n"
    return cleaned + block


def _normalize_fake_token(line):
    text = line.strip()
    if not text or text.startswith("#"):
        return ""
    if text.startswith("- "):
        text = text[2:].strip()
    if " #" in text:
        text = text.split(" #", 1)[0].strip()
    return text.strip("'\"").strip().lower()


def render_fake_filter(existing, domains, edu_fallback=False):
    cleaned, _ = strip_managed_block(existing)
    existing_set = set()
    for line in cleaned.splitlines():
        token = _normalize_fake_token(line)
        if token:
            existing_set.add(token)
    candidates = ["+." + domain for domain in domains]
    if edu_fallback:
        candidates.append("+.edu.cn")
    seen = set()
    managed = []
    for item in candidates:
        low = item.lower()
        if low in seen or low in existing_set:
            continue
        seen.add(low)
        managed.append(item)
    if not managed:
        return cleaned
    block = BEGIN_MARKER + "\n" + "\n".join(managed) + "\n" + END_MARKER + "\n"
    if not cleaned:
        return block
    if not cleaned.endswith("\n"):
        cleaned += "\n"
    return cleaned + block


def render_direct_rules(existing, domains, campus_server, edu_fallback=False, extra_cidrs=None):
    cleaned, _ = strip_managed_block(existing)
    candidates = ["DOMAIN-SUFFIX,%s,DIRECT" % domain for domain in domains]
    if edu_fallback:
        candidates.append("DOMAIN-SUFFIX,edu.cn,DIRECT")
    ip_obj = ipaddress.ip_address(campus_server)
    if ip_obj.version == 4:
        candidates.append("IP-CIDR,%s/32,DIRECT,no-resolve" % ip_obj)
    else:
        candidates.append("IP-CIDR6,%s/128,DIRECT,no-resolve" % ip_obj)
    for cidr in extra_cidrs or ():
        try:
            net_obj = ipaddress.IPv4Network(str(cidr).strip(), strict=False)
            candidates.append("IP-CIDR,%s,DIRECT,no-resolve" % net_obj)
        except ValueError:
            pass

    if not cleaned.strip():
        seen = set()
        lines = ["rules:", BEGIN_MARKER]
        for rule in candidates:
            low = rule.lower()
            if low not in seen:
                seen.add(low)
                lines.append("- " + rule)
        lines.append(END_MARKER)
        return "\n".join(lines) + "\n"

    raw_lines = cleaned[:-1].split("\n") if cleaned.endswith("\n") else cleaned.split("\n")
    rules_idx = -1
    for idx, line in enumerate(raw_lines):
        if _RULES_HDR_RE.match(line):
            rules_idx = idx
            break
    if rules_idx < 0:
        raise ValueError("openclash_custom_rules.list has no top-level rules: section")

    indent = ""
    indent_set = False
    existing_rules = set()
    for line in raw_lines[rules_idx + 1:]:
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        if _TOP_KEY_RE.match(line):
            break
        match = _RULE_ITEM_RE.match(line)
        if match:
            if not indent_set:
                indent = match.group(1)
                indent_set = True
            rule_text = match.group(2)
            if " #" in rule_text:
                rule_text = rule_text.split(" #", 1)[0].strip()
            existing_rules.add(rule_text.strip("'\"").strip().lower())

    seen = set()
    managed = []
    for rule in candidates:
        low = rule.lower()
        if low in seen or low in existing_rules:
            continue
        seen.add(low)
        managed.append(indent + "- " + rule)
    if not managed:
        return cleaned

    block = [indent + BEGIN_MARKER] + managed + [indent + END_MARKER]
    result = raw_lines[:rules_idx + 1] + block + raw_lines[rules_idx + 1:]
    return "\n".join(result) + "\n"


def _uci_words(line):
    try:
        return shlex.split(line, comments=False)
    except ValueError:
        return line.split()


def _openclash_section(raw):
    for line in raw.splitlines():
        words = _uci_words(line.strip())
        if len(words) >= 3 and words[0] == "config" and words[1] == "openclash":
            return words[2]
    return ""


def _uci_snapshot(raw, section, option):
    current = ""
    value = None
    for line in raw.splitlines():
        words = _uci_words(line.strip())
        if not words:
            continue
        if words[0] == "config":
            current = words[2] if len(words) > 2 else ""
        elif current == section and len(words) > 2 and words[1] == option and words[0] in ("option", "list"):
            if value is None:
                value = {"list": words[0] == "list", "values": []}
            value["values"].append(words[2])
    return value


def default_shell_syntax_check(path):
    sh_path = shutil.which("sh")
    if not sh_path:
        return
    res = subprocess.run([sh_path, "-n", path], capture_output=True, text=True, timeout=15)
    if res.returncode:
        detail = (res.stderr or res.stdout or "syntax error").strip()
        raise ValueError("shell syntax validation failed: " + detail)


def render_overwrite_script(existing, campus_server, enforce_bootstrap=True, strip_geosite_cn=False):
    cleaned, _ = strip_managed_block(existing)
    if not _OVERWRITE_RUBY_RE.search(cleaned):
        raise ValueError("openclash_custom_overwrite.sh does not appear to be an OpenClash ruby overwrite script")
    if not enforce_bootstrap and not strip_geosite_cn:
        return cleaned
    server = str(ipaddress.ip_address((campus_server or "10.1.1.1").strip())) if enforce_bootstrap else ""

    ruby_parts = ["sf_val['dns'] = {} unless sf_val['dns'].is_a?(Hash)"]
    if enforce_bootstrap:
        ruby_parts.append("sf_val['dns']['default-nameserver'] = ['%s']" % server)
        ruby_parts.append("sf_val['dns']['proxy-server-nameserver'] = ['%s']" % server)
    if strip_geosite_cn:
        ruby_parts.append("_f = sf_val['dns']['fake-ip-filter']; _f.delete('geosite:cn') if _f.is_a?(Array)")
    ruby_expr = "; ".join(ruby_parts)

    block_lines = [
        BEGIN_MARKER,
        'if [ -n "${CONFIG_FILE:-$1}" ]; then',
        '\t_sf_cfg="${CONFIG_FILE:-$1}"',
        '\t_sf_rb="%s"' % ruby_expr,
        '\tif command -v write_ruby_part >/dev/null 2>&1; then',
        '\t\twrite_ruby_part "threads.each(&:join); threads.clear; yaml_file_path=\'$_sf_cfg\'; if Value.is_a?(Hash); sf_val = Value; $_sf_rb; end; nil"',
        '\telif command -v ruby >/dev/null 2>&1; then',
        '\t\truby -ryaml -e "p = ARGV[0]; sf_val = YAML.load_file(p); sf_val = {} unless sf_val.is_a?(Hash); $_sf_rb; File.open(p, \'w\') { |f| YAML.dump(sf_val, f) }" "$_sf_cfg"',
        '\tfi',
        'fi',
        END_MARKER,
    ]

    raw_lines = cleaned[:-1].split("\n") if cleaned.endswith("\n") else cleaned.split("\n")
    exit_idxs = []
    for idx, line in enumerate(raw_lines):
        if line != line.lstrip(" \t"):
            continue
        if _TOP_EXIT_RE.match(line):
            exit_idxs.append(idx)
    if exit_idxs:
        last_idx = exit_idxs[-1]
        if len(exit_idxs) > 1 or not _TOP_EXIT0_RE.match(raw_lines[last_idx]):
            raise ValueError("openclash_custom_overwrite.sh contains an earlier or non-zero top-level exit; refusing to insert managed block")
        result = raw_lines[:last_idx] + block_lines + raw_lines[last_idx:]
        return "\n".join(result) + "\n"
    return "\n".join(raw_lines + block_lines) + "\n"


def render_firewall_rules_script(existing):
    cleaned, _ = strip_managed_block(existing or "")
    if not cleaned.strip():
        cleaned = "#!/bin/sh\nexit 0\n"
    block_lines = [
        BEGIN_MARKER,
        "for _sf_ipver in -4 -6; do",
        "\tip $_sf_ipver rule show 2>/dev/null | while IFS= read -r _sf_line; do",
        '\t\tcase "$_sf_line" in',
        '\t\t\t*"fwmark 0x162 lookup 354"*)',
        '\t\t\t\t_sf_pref="${_sf_line%%:*}"',
        '\t\t\t\tip $_sf_ipver rule del pref "$_sf_pref" fwmark 0x162 lookup 354 2>/dev/null || ip $_sf_ipver rule del fwmark 0x162 lookup 354 2>/dev/null || true',
        '\t\t\t\tif ! ip $_sf_ipver rule show 2>/dev/null | grep -Fq "fwmark 0x162/0xffff lookup 354"; then',
        '\t\t\t\t\tip $_sf_ipver rule add pref "${_sf_pref:-12009}" fwmark 0x162/0xffff lookup 354 2>/dev/null || ip $_sf_ipver rule add pref 12009 fwmark 0x162/0xffff lookup 354 2>/dev/null || true',
        "\t\t\t\tfi",
        "\t\t\t\t;;",
        "\t\tesac",
        "\tdone",
        "done",
        END_MARKER,
    ]
    raw_lines = cleaned[:-1].split("\n") if cleaned.endswith("\n") else cleaned.split("\n")
    exit_idxs = [
        idx for idx, line in enumerate(raw_lines)
        if line == line.lstrip(" \t") and _TOP_EXIT_RE.match(line)
    ]
    if exit_idxs:
        last_idx = exit_idxs[-1]
        if len(exit_idxs) > 1 or not _TOP_EXIT0_RE.match(raw_lines[last_idx]):
            raise ValueError("openclash_custom_firewall_rules.sh contains an earlier or non-zero top-level exit; refusing to insert managed block")
        result = raw_lines[:last_idx] + block_lines + raw_lines[last_idx:]
        return "\n".join(result) + "\n"
    return "\n".join(raw_lines + block_lines) + "\n"


def _atomic_write(path, data, mode=0o644, validator=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = os.path.join(os.path.dirname(path), ".srunfusion-oc-" + os.urandom(8).hex() + ".tmp")
    try:
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
        os.chmod(tmp, mode)
        if validator is not None:
            validator(tmp)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _cleanup_file(path, owner, shell_check=None):
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8", errors="replace") as stream:
        raw = stream.read()
    cleaned, had_block = strip_managed_block(raw)
    if not had_block:
        return False
    trimmed = cleaned.strip()
    if not owner.get("existed") and trimmed in ("", "rules:", "#!/bin/sh\nexit 0"):
        os.unlink(path)
        return True
    mode = int(owner.get("mode") or 0o644)
    validator = (shell_check or default_shell_syntax_check) if path.endswith(".sh") else None
    _atomic_write(path, cleaned.encode("utf-8"), mode, validator=validator)
    return True


def detect_openclash_public_dns_servers(raw_uci, campus_server="10.1.1.1"):
    result = []
    seen = set()
    in_dns = False
    enabled = True
    ip_val = ""

    def flush():
        nonlocal in_dns, enabled, ip_val
        if in_dns and enabled and ip_val and ip_val not in (campus_server, "127.0.0.1", "::1") and ip_val not in seen:
            seen.add(ip_val)
            result.append(ip_val)
        in_dns = False
        enabled = True
        ip_val = ""

    for line in raw_uci.splitlines():
        words = _uci_words(line.strip())
        if not words:
            continue
        if words[0] == "config":
            flush()
            if len(words) >= 2 and words[1] == "dns_servers":
                in_dns = True
            continue
        if in_dns and words[0] == "option" and len(words) >= 3:
            if words[1] == "enabled":
                enabled = words[2] != "0"
            elif words[1] == "ip":
                ip_val = words[2].strip()
    flush()
    return sorted(result)


def detect_external_dnsmasq_conflicts(snippet_dir, campus_server="10.1.1.1"):
    try:
        names = sorted(os.listdir(snippet_dir))
    except OSError:
        return []
    conflicts = []
    seen = set()
    for name in names:
        if not name.endswith(".conf") or name == "srunfusion-dns.conf":
            continue
        full_path = os.path.join(snippet_dir, name)
        if not os.path.isfile(full_path):
            continue
        try:
            with open(full_path, encoding="utf-8", errors="replace") as stream:
                lines = stream.readlines()
        except OSError:
            continue
        for raw_line in lines:
            trimmed = raw_line.strip()
            if not trimmed.startswith("server="):
                continue
            val = trimmed[len("server="):].strip()
            if not val or val.startswith("/"):
                continue
            host = val.split("#", 1)[0]
            if host in ("127.0.0.1", "::1", campus_server):
                continue
            item = "%s: server=%s" % (name, val)
            if item not in seen:
                seen.add(item)
                conflicts.append(item)
    return sorted(conflicts)


def _uci_package_enabled(raw_uci, *option_names):
    for line in raw_uci.splitlines():
        words = _uci_words(line.strip())
        if len(words) < 3 or words[0] != "option":
            continue
        if words[1] in option_names:
            val = words[2].strip().lower()
            if val not in ("", "0", "nil", "false", "off"):
                return True
    return False


def inspect_openclash(config, runner=None):
    run_fn = runner or subprocess.run
    dns_cfg = config.get("dns", {}) if isinstance(config, dict) else {}
    campus_server = str(dns_cfg.get("campus_server") or "10.1.1.1").strip()
    campus_only = bool(dns_cfg.get("campus_only", False)) or (
        "servers" in dns_cfg and dns_cfg.get("servers") == [] and dns_cfg.get("campus_enabled", True)
    )
    custom_dir = (dns_cfg.get("openclash_dir") or "").strip() or DEFAULT_CUSTOM_DIR
    overwrite_path = os.path.join(custom_dir, "openclash_custom_overwrite.sh")
    overwrite_exists = os.path.exists(overwrite_path)
    overwrite_synced = False
    if overwrite_exists:
        try:
            with open(overwrite_path, encoding="utf-8", errors="replace") as stream:
                overwrite_synced = BEGIN_MARKER in stream.read()
        except OSError:
            pass
    fw_rules_path = os.path.join(custom_dir, "openclash_custom_firewall_rules.sh")
    fw_rules_synced = False
    if os.path.exists(fw_rules_path):
        try:
            with open(fw_rules_path, encoding="utf-8", errors="replace") as stream:
                fw_rules_synced = BEGIN_MARKER in stream.read()
        except OSError:
            pass
    overwrite_sync_enabled = bool(dns_cfg.get("openclash_overwrite_sync", False))
    enforce_bootstrap_dns = bool(dns_cfg.get("openclash_enforce_bootstrap_dns", True))
    bootstrap_mitigated = overwrite_sync_enabled and enforce_bootstrap_dns and overwrite_synced

    report = {
        "installed": False,
        "sync_enabled": bool(dns_cfg.get("openclash_sync", False)),
        "direct_rules_enabled": bool(dns_cfg.get("openclash_direct_rules", True)),
        "edu_fallback_enabled": bool(dns_cfg.get("openclash_edu_fallback", False)),
        "overwrite_sync_enabled": overwrite_sync_enabled,
        "enforce_bootstrap_dns": enforce_bootstrap_dns,
        "bootstrap_dns_mitigated": bootstrap_mitigated,
        "strip_geosite_cn": bool(dns_cfg.get("openclash_strip_geosite_cn", False)),
        "overwrite_exists": overwrite_exists,
        "overwrite_synced": overwrite_synced,
        "firewall_rules_synced": fw_rules_synced,
        "campus_only": campus_only,
        "custom_name_policy": "",
        "custom_fakeip_filter": "",
        "enable_custom_clash_rules": "",
        "enable_meta_sniffer": "",
        "openclash_public_dns": [],
        "dnsmasq_conflicts": [],
        "turboacc_dns_caching": False,
        "other_dns_plugins": [],
        "fwmark_conflicts": [],
        "warnings": [],
    }
    warnings = []

    def _safe_run(argv):
        try:
            return run_fn(argv, capture_output=True, text=True, timeout=15)
        except OSError:
            return type("_Res", (), {"returncode": 1, "stdout": "", "stderr": ""})()

    oc_res = _safe_run(["uci", "-q", "export", "openclash"])
    if oc_res.returncode == 0:
        raw_uci = oc_res.stdout or ""
        section = _openclash_section(raw_uci)
        if section:
            report["installed"] = True
            for opt in ("custom_name_policy", "custom_fakeip_filter", "enable_custom_clash_rules", "enable_meta_sniffer"):
                snap = _uci_snapshot(raw_uci, section, opt)
                report[opt] = snap["values"][0] if snap and snap.get("values") else ""
            pub_dns = detect_openclash_public_dns_servers(raw_uci, campus_server)
            report["openclash_public_dns"] = pub_dns
            if pub_dns and not bootstrap_mitigated:
                warnings.append(
                    "OpenClash @dns_servers 存在启用的外部公共 DNS（%s），校园网可能阻断或超时；建议关闭或启用终态覆写锁定 Bootstrap DNS"
                    % ", ".join(pub_dns)
                )
            if dns_cfg.get("enabled", False) and not campus_only:
                warnings.append("检测到 OpenClash：建议开启“仅校内域名分流（campus_only）”，避免与代理 DNS 抢答")
            if report["enable_meta_sniffer"] != "1":
                if report["strip_geosite_cn"]:
                    warnings.append("已勾选移除 geosite:cn，但 OpenClash 未开启 enable_meta_sniffer=1，强烈建议开启域名嗅探防止国内流量误走代理")
                else:
                    warnings.append("建议在 OpenClash 中开启域名嗅探（enable_meta_sniffer=1）提升 Fake-IP / 直连分流准确度")

    snippet_dir = dns_cfg.get("snippet_dir") or "/tmp/dnsmasq.d"
    dnsmasq_conflicts = detect_external_dnsmasq_conflicts(snippet_dir, campus_server)
    report["dnsmasq_conflicts"] = dnsmasq_conflicts
    if dnsmasq_conflicts:
        warnings.append("dnsmasq 片段目录存在其他全局上游（%s），可能引发校园网超时或 DNS 抢答污染" % "；".join(dnsmasq_conflicts))

    turbo_res = _safe_run(["uci", "-q", "export", "turboacc"])
    if turbo_res.returncode == 0 and _uci_package_enabled(turbo_res.stdout or "", "dns_caching"):
        report["turboacc_dns_caching"] = True
        warnings.append("检测到 TurboACC 已开启 dns_caching（pdnsd/上游缓存），校园网下易写入不可达公网 DNS，建议关闭")

    other_plugins = []
    for pkg, opts in (
        ("mosdns", ("enabled",)),
        ("shadowsocksr", ("global_server",)),
        ("passwall", ("enabled",)),
        ("passwall2", ("enabled",)),
    ):
        res = _safe_run(["uci", "-q", "export", pkg])
        if res.returncode == 0 and _uci_package_enabled(res.stdout or "", *opts):
            other_plugins.append(pkg)
    report["other_dns_plugins"] = other_plugins
    if other_plugins:
        warnings.append("检测到其他已启用的代理/DNS 插件（%s），请避免多套插件同时接管 dnsmasq 或 :53 端口" % ", ".join(other_plugins))

    rules_res = _safe_run(["ip", "-4", "rule", "show"])
    if rules_res.returncode == 0:
        fw_conflicts = detect_fwmark_conflicts(rules_res.stdout or "")
        report["fwmark_conflicts"] = fw_conflicts
        if fw_conflicts:
            warnings.append("检测到与 0x00ff0000 重叠的 fwmark 规则，请确认外部代理掩码限定为 /0xffff")

    report["warnings"] = warnings
    return report


def detect_fwmark_conflicts(rules_text):
    conflicts = []
    for line in rules_text.splitlines():
        trimmed = line.strip()
        if _OWN_FWMARK_RE.match(trimmed):
            continue
        match = _FWMARK_RE.search(trimmed)
        if not match:
            continue
        mask = int(match.group(2), 0) if match.group(2) else 0xffffffff
        if mask & 0x00ff0000:
            conflicts.append(trimmed)
    return conflicts


class OpenClashManager:
    def __init__(self, config, runtime_dir="/var/run/srunfusion", runner=None, shell_check=None):
        self.dns = config.get("dns", {}) if isinstance(config, dict) else {}
        self.routing = config.get("routing", {}) if isinstance(config, dict) else {}
        self.runtime = runtime_dir
        self.journal_path = os.path.join(runtime_dir, "openclash.json")
        self.runner = runner or subprocess.run
        self.shell_check = shell_check or default_shell_syntax_check

    def _run(self, argv):
        try:
            return self.runner(argv, capture_output=True, text=True, timeout=15)
        except OSError as error:
            return type("_Res", (), {"returncode": 127, "stdout": "", "stderr": str(error)})()

    def _read_journal(self):
        if not os.path.exists(self.journal_path):
            return None
        with open(self.journal_path, encoding="utf-8") as stream:
            return json.load(stream)

    def _write_journal(self, value):
        os.makedirs(self.runtime, mode=0o700, exist_ok=True)
        _atomic_write(self.journal_path, json.dumps(value, sort_keys=True).encode("utf-8"), 0o600)

    @staticmethod
    def _should_restore_uci(journal, key, current, owned, old):
        if journal.get("uci_restoring", {}).get(key):
            return current != old
        return (
            current is not None
            and not current.get("list")
            and current.get("values") == [owned]
        )

    def _restore_uci_key(self, journal, key, old):
        res = self._run(["uci", "-q", "delete", key])
        if res.returncode:
            raise OSError("uci delete failed for " + key)
        if old and old.get("values"):
            action = "add_list" if old.get("list") else "set"
            for val in old["values"]:
                res = self._run(["uci", action, "%s=%s" % (key, val)])
                if res.returncode:
                    journal.setdefault("uci_restoring", {})[key] = True
                    self._write_journal(journal)
                    raise OSError("uci restore failed for " + key)
        journal.get("uci_restoring", {}).pop(key, None)

    def apply(self):
        sync_lists = bool(self.dns.get("openclash_sync", False))
        sync_overwrite = bool(self.dns.get("openclash_overwrite_sync", False))
        if not sync_lists and not sync_overwrite:
            self.cleanup()
            return {"state": "disabled"}

        export_res = self._run(["uci", "-q", "export", "openclash"])
        if export_res.returncode:
            return {"state": "not_installed"}
        raw_uci = export_res.stdout or ""
        section = _openclash_section(raw_uci)
        if not section:
            return {"state": "not_installed"}

        custom_dir = (self.dns.get("openclash_dir") or "").strip() or DEFAULT_CUSTOM_DIR
        if custom_dir == DEFAULT_CUSTOM_DIR and not os.path.exists(custom_dir):
            return {"state": "not_installed"}

        campus_server, domains = _validated_campus(self.dns)
        edu_fallback = bool(self.dns.get("openclash_edu_fallback", False))
        direct_rules = bool(self.dns.get("openclash_direct_rules", True))
        enforce_bootstrap = bool(self.dns.get("openclash_enforce_bootstrap_dns", True))
        strip_geosite_cn = bool(self.dns.get("openclash_strip_geosite_cn", False))

        prev = self._read_journal() or {}
        journal = {
            "version": 1,
            "custom_dir": custom_dir,
            "section": section,
            "files": dict(prev.get("files") or {}),
            "uci_old": dict(prev.get("uci_old") or {}),
            "uci_owned": dict(prev.get("uci_owned") or {}),
            "uci_restoring": dict(prev.get("uci_restoring") or {}),
        }

        plans = []
        file_specs = []
        if sync_lists:
            file_specs.extend([
                (
                    os.path.join(custom_dir, "openclash_custom_domain_dns_policy.list"),
                    0o644,
                    False,
                    None,
                    lambda text: render_name_policy(text, domains, campus_server, edu_fallback),
                ),
                (
                    os.path.join(custom_dir, "openclash_custom_fake_filter.list"),
                    0o644,
                    False,
                    None,
                    lambda text: render_fake_filter(text, domains, edu_fallback),
                ),
            ])
            if direct_rules:
                extra_cidrs = self.routing.get("extra_excluded_cidrs") or ()
                file_specs.append((
                    os.path.join(custom_dir, "openclash_custom_rules.list"),
                    0o644,
                    False,
                    None,
                    lambda text: render_direct_rules(text, domains, campus_server, edu_fallback, extra_cidrs=extra_cidrs),
                ))
        if sync_overwrite:
            file_specs.append((
                os.path.join(custom_dir, "openclash_custom_overwrite.sh"),
                0o755,
                True,
                self.shell_check,
                lambda text: render_overwrite_script(text, campus_server, enforce_bootstrap, strip_geosite_cn),
            ))
        fw_rules_path = os.path.join(custom_dir, "openclash_custom_firewall_rules.sh")
        if sync_lists or (sync_overwrite and os.path.exists(fw_rules_path)):
            file_specs.append((
                fw_rules_path,
                0o755,
                False,
                self.shell_check,
                render_firewall_rules_script,
            ))

        for path, mode, must_exist, validator, renderer in file_specs:
            existed = os.path.exists(path)
            if must_exist and not existed:
                raise FileNotFoundError("%s not found; refusing to create overwrite script from scratch" % os.path.basename(path))
            existing = ""
            if existed:
                with open(path, encoding="utf-8", errors="replace") as stream:
                    existing = stream.read()
            rendered = renderer(existing)
            plans.append({
                "path": path,
                "content": rendered,
                "existed": existed,
                "changed": (not existed) or (rendered != existing),
                "mode": mode,
                "validator": validator,
            })

        changed = False
        wanted_files = {p["path"] for p in plans}
        for p in plans:
            entry = journal["files"].setdefault(p["path"], {"existed": p["existed"], "last_sha256": "", "mode": p["mode"]})
            entry["mode"] = p["mode"]
        for path in sorted(list(journal["files"])):
            if path in wanted_files:
                continue
            if _cleanup_file(path, journal["files"][path], shell_check=self.shell_check):
                changed = True
            del journal["files"][path]

        want_uci = []
        if sync_lists:
            want_uci.extend([
                ("custom_name_policy", "1"),
                ("custom_fakeip_filter", "1"),
            ])
            if direct_rules:
                want_uci.append(("enable_custom_clash_rules", "1"))
        want_map = {"openclash.%s.%s" % (section, opt): val for opt, val in want_uci}

        uci_mutated = False
        for key in sorted(list(journal["uci_owned"])):
            if key in want_map:
                continue
            parts = key.split(".", 2)
            if len(parts) == 3 and parts[0] == "openclash":
                current = _uci_snapshot(raw_uci, parts[1], parts[2])
                if self._should_restore_uci(journal, key, current, journal["uci_owned"][key], journal["uci_old"].get(key)):
                    self._restore_uci_key(journal, key, journal["uci_old"].get(key))
                    uci_mutated = True
            journal["uci_old"].pop(key, None)
            journal["uci_owned"].pop(key, None)
            journal["uci_restoring"].pop(key, None)

        to_set = []
        for opt, val in want_uci:
            key = "openclash.%s.%s" % (section, opt)
            current = _uci_snapshot(raw_uci, section, opt)
            if key not in journal["uci_old"]:
                journal["uci_old"][key] = current
            journal["uci_owned"][key] = val
            if current is None or current.get("list") or current.get("values") != [val]:
                to_set.append((opt, val))

        self._write_journal(journal)

        for p in plans:
            raw_bytes = p["content"].encode("utf-8")
            if p["changed"]:
                _atomic_write(p["path"], raw_bytes, p["mode"], validator=p["validator"])
                changed = True
            journal["files"][p["path"]]["last_sha256"] = hashlib.sha256(raw_bytes).hexdigest()

        for opt, val in to_set:
            res = self._run(["uci", "set", "openclash.%s.%s=%s" % (section, opt, val)])
            if res.returncode:
                raise OSError("uci set failed for openclash." + opt)
            uci_mutated = True

        if uci_mutated:
            res = self._run(["uci", "commit", "openclash"])
            if res.returncode:
                raise OSError("uci commit openclash failed")
            changed = True

        self._write_journal(journal)
        return {
            "state": "applied",
            "changed": changed,
            "reload_required": changed,
            "direct_rules": sync_lists and direct_rules,
            "edu_fallback": sync_lists and edu_fallback,
            "overwrite_sync": sync_overwrite,
            "enforce_bootstrap_dns": sync_overwrite and enforce_bootstrap,
            "strip_geosite_cn": sync_overwrite and strip_geosite_cn,
            "files": [p["path"] for p in plans],
        }

    def cleanup(self):
        journal = self._read_journal()
        if not journal:
            return
        for path in sorted(list(journal.get("files") or {})):
            _cleanup_file(path, journal["files"][path], shell_check=self.shell_check)
            del journal["files"][path]

        if journal.get("uci_owned") or journal.get("uci_restoring"):
            export_res = self._run(["uci", "-q", "export", "openclash"])
            if not export_res.returncode:
                raw_uci = export_res.stdout or ""
                uci_mutated = False
                for key in sorted(list(journal.get("uci_owned") or {})):
                    parts = key.split(".", 2)
                    if len(parts) == 3 and parts[0] == "openclash":
                        current = _uci_snapshot(raw_uci, parts[1], parts[2])
                        if self._should_restore_uci(
                            journal, key, current, journal["uci_owned"][key], journal.get("uci_old", {}).get(key)
                        ):
                            self._restore_uci_key(journal, key, journal.get("uci_old", {}).get(key))
                            uci_mutated = True
                    journal.get("uci_old", {}).pop(key, None)
                    journal.get("uci_owned", {}).pop(key, None)
                    journal.get("uci_restoring", {}).pop(key, None)
                if uci_mutated:
                    res = self._run(["uci", "commit", "openclash"])
                    if res.returncode:
                        raise OSError("uci commit openclash failed")
        if os.path.exists(self.journal_path):
            os.unlink(self.journal_path)
