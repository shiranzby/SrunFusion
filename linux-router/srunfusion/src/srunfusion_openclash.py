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


def _atomic_write(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = os.path.join(os.path.dirname(path), ".srunfusion-oc-" + os.urandom(8).hex() + ".tmp")
    try:
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _cleanup_file(path, owner):
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8", errors="replace") as stream:
        raw = stream.read()
    cleaned, had_block = strip_managed_block(raw)
    if not had_block:
        return False
    trimmed = cleaned.strip()
    if not owner.get("existed") and trimmed in ("", "rules:"):
        os.unlink(path)
        return True
    _atomic_write(path, cleaned.encode("utf-8"), 0o644)
    return True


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
    def __init__(self, config, runtime_dir="/var/run/srunfusion", runner=None):
        self.dns = config.get("dns", {}) if isinstance(config, dict) else {}
        self.routing = config.get("routing", {}) if isinstance(config, dict) else {}
        self.runtime = runtime_dir
        self.journal_path = os.path.join(runtime_dir, "openclash.json")
        self.runner = runner or subprocess.run

    def _run(self, argv):
        return self.runner(argv, capture_output=True, text=True, timeout=15)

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
        if not bool(self.dns.get("openclash_sync", False)):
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
        file_specs = [
            (
                os.path.join(custom_dir, "openclash_custom_domain_dns_policy.list"),
                lambda text: render_name_policy(text, domains, campus_server, edu_fallback),
            ),
            (
                os.path.join(custom_dir, "openclash_custom_fake_filter.list"),
                lambda text: render_fake_filter(text, domains, edu_fallback),
            ),
        ]
        if direct_rules:
            extra_cidrs = self.routing.get("extra_excluded_cidrs") or ()
            file_specs.append((
                os.path.join(custom_dir, "openclash_custom_rules.list"),
                lambda text: render_direct_rules(text, domains, campus_server, edu_fallback, extra_cidrs=extra_cidrs),
            ))

        for path, renderer in file_specs:
            existed = os.path.exists(path)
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
            })

        changed = False
        wanted_files = {p["path"] for p in plans}
        for p in plans:
            journal["files"].setdefault(p["path"], {"existed": p["existed"], "last_sha256": ""})
        for path in sorted(list(journal["files"])):
            if path in wanted_files:
                continue
            if _cleanup_file(path, journal["files"][path]):
                changed = True
            del journal["files"][path]

        want_uci = [
            ("custom_name_policy", "1"),
            ("custom_fakeip_filter", "1"),
        ]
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
                _atomic_write(p["path"], raw_bytes, 0o644)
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
            "direct_rules": direct_rules,
            "edu_fallback": edu_fallback,
            "files": [p["path"] for p in plans],
        }

    def cleanup(self):
        journal = self._read_journal()
        if not journal:
            return
        for path in sorted(list(journal.get("files") or {})):
            _cleanup_file(path, journal["files"][path])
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
