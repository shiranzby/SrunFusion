"""Turn wireless observations into a stable same-SSID association plan."""
import ipaddress
import math
import re
import time


DEFAULT_RECONNECT_DELAY = 3.0
DEFAULT_FAILURE_COOLDOWN = 30.0
DEFAULT_FAILURE_LIMIT = 3


def normalize_bssid(value):
    value = str(value or "").strip().lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value):
        return ""
    if value == "00:00:00:00:00:00" or int(value[:2], 16) & 1:
        return ""
    return value


def _number(value, default=None):
    try:
        number = float(value)
        return number if math.isfinite(number) else default
    except (TypeError, ValueError):
        return default


def channel_to_freq(channel):
    """Convert an IEEE 802.11 channel number (2.4/5 GHz) to MHz."""
    try:
        ch = int(channel)
    except (TypeError, ValueError):
        raise ValueError("无效的指定信道") from None
    if 1 <= ch <= 13:
        return 2407 + 5 * ch
    if ch == 14:
        return 2484
    if 32 <= ch <= 177:
        return 5000 + 5 * ch
    raise ValueError("不支持的无线信道编号: %s" % ch)


def freq_to_channel(freq):
    """Convert a center frequency in MHz to a Wi-Fi channel number."""
    try:
        mhz = int(freq)
    except (TypeError, ValueError):
        return None
    if 2412 <= mhz <= 2472 and (mhz - 2407) % 5 == 0:
        return (mhz - 2407) // 5
    if mhz == 2484:
        return 14
    if 5160 <= mhz <= 5885 and (mhz - 5000) % 5 == 0:
        return (mhz - 5000) // 5
    if 5955 <= mhz <= 7115 and (mhz - 5950) % 5 == 0:
        return (mhz - 5950) // 5
    return None


def parse_iw_phy_channels(output):
    """Parse usable Wi-Fi channels from ``iw phy <phy> info`` output."""
    channels = []
    seen = set()
    for raw in str(output or "").splitlines():
        match = re.match(r"^\s*\*\s*(\d+(?:\.\d+)?)\s+MHz\s+\[(\d+)\](.*)$", raw)
        if not match:
            continue
        rest = match.group(3) or ""
        if "(disabled)" in rest.lower():
            continue
        freq = int(float(match.group(1)))
        channel = int(match.group(2))
        if channel in seen:
            continue
        seen.add(channel)
        dbm_match = re.search(r"\((-?[0-9]+(?:\.[0-9]+)?)\s+dBm\)", rest)
        max_dbm = float(dbm_match.group(1)) if dbm_match else None
        band = "2.4 GHz" if freq < 3000 else ("5 GHz" if freq < 5900 else "6 GHz")
        lower = rest.lower()
        channels.append({
            "channel": channel,
            "freq": freq,
            "band": band,
            "max_dbm": max_dbm,
            "radar": "radar detection" in lower,
            "no_ir": "no ir" in lower or "passive" in lower,
        })
    return channels


def parse_preferred_channels(value):
    """Parse empty/'auto' or comma/space-separated Wi-Fi channels."""
    if value is None:
        return (), ()
    if isinstance(value, (list, tuple)):
        tokens = [str(item).strip() for item in value if str(item).strip()]
    else:
        text = str(value).strip()
        if not text or text.lower() == "auto":
            return (), ()
        tokens = [part for part in re.split(r"[\s,，]+", text) if part]
    pairs = []
    seen = set()
    for tok in tokens:
        if not re.fullmatch(r"[0-9]{1,3}", tok):
            raise ValueError("无效的指定信道")
        ch = int(tok)
        freq = channel_to_freq(ch)
        if ch not in seen:
            seen.add(ch)
            pairs.append((ch, freq))
    pairs.sort()
    return tuple(ch for ch, _ in pairs), tuple(freq for _, freq in pairs)


def parse_iw_scan(output, target_ssid):
    """Parse the relevant fields from ``iw dev IFACE scan`` output.

    A scan can contain several BSS entries with the same SSID.  Hidden,
    malformed, and unrelated entries are ignored.
    """
    candidates = []
    current = None

    def commit():
        if not current or current.get("ssid") != target_ssid:
            return
        bssid = normalize_bssid(current.get("bssid"))
        freq = current.get("freq")
        signal = current.get("signal_dbm")
        if not bssid or not isinstance(freq, int) or signal is None:
            return
        candidates.append({
            "ssid": target_ssid,
            "bssid": bssid,
            "freq": freq,
            "signal_dbm": signal,
        })

    for raw in str(output or "").splitlines():
        line = raw.lstrip()
        if line.startswith("BSS "):
            commit()
            fields = line.split()
            current = {"bssid": fields[1].split("(")[0]} if len(fields) >= 2 else None
            continue
        if current is None:
            continue
        if line.startswith("freq:"):
            value = _number(line.split(":", 1)[1].strip())
            if value is not None:
                current["freq"] = int(value)
        elif line.startswith("signal:"):
            fields = line.split(":", 1)[1].split()
            value = _number(fields[0]) if fields else None
            if value is not None:
                current["signal_dbm"] = value
        elif line.startswith("SSID:"):
            current["ssid"] = line.split(":", 1)[1].removeprefix(" ")
    commit()
    return candidates


def parse_iw_link(output):
    """Parse the current association from ``iw dev IFACE link`` output."""
    text = str(output or "")
    if "Not connected." in text:
        return None
    match = re.search(r"Connected to ([0-9a-fA-F:]{17})", text)
    if not match or not (bssid := normalize_bssid(match.group(1))):
        return None
    result = {"bssid": bssid}
    for raw in text.splitlines():
        line = raw.lstrip()
        if line.startswith("SSID:"):
            result["ssid"] = line.split(":", 1)[1].removeprefix(" ")
        elif line.startswith("freq:"):
            value = _number(line.split(":", 1)[1].strip())
            if value is not None:
                result["freq"] = int(value)
        elif line.startswith("signal:"):
            fields = line.split(":", 1)[1].split()
            value = _number(fields[0]) if fields else None
            if value is not None:
                result["signal_dbm"] = value
    return result


def lease_ready(lease):
    """Require a usable IPv4. A host route can replace a default gateway."""
    if not isinstance(lease, dict):
        return False
    address = str(lease.get("ipv4") or lease.get("address") or "").strip()
    gateway = str(lease.get("gateway") or lease.get("router") or "").strip()
    try:
        parsed = ipaddress.IPv4Address(address)
        if gateway:
            ipaddress.IPv4Address(gateway)
    except ValueError:
        return False
    return not (parsed.is_link_local or parsed.is_loopback or parsed.is_multicast
                or parsed.is_unspecified or parsed.is_reserved)


def _candidate_key(candidate):
    return normalize_bssid(candidate.get("bssid"))


def select_candidate(
    candidates,
    current_bssid="",
    preferred_bssid="",
    blocked_bssids=(),
    preferred_freqs=(),
    strict_freqs=False,
):
    """Select one AP without treating an equal SSID as a unique network.

    The current association wins whenever it remains visible.  A configured
    preference is next.  Only then is the strongest unblocked AP considered.
    When ``preferred_freqs`` is supplied, matching channels are preferred (or
    strictly required when ``strict_freqs`` is true).
    """
    blocked = {normalize_bssid(value) for value in blocked_bssids}
    usable = [
        item for item in candidates
        if _candidate_key(item) and _candidate_key(item) not in blocked
    ]
    if preferred_freqs:
        freq_set = {int(freq) for freq in preferred_freqs if int(freq) > 0}
        matched = [item for item in usable if int(item.get("freq") or 0) in freq_set]
        if strict_freqs:
            usable = matched
        elif matched:
            usable = matched
    if not usable:
        return None

    current = normalize_bssid(current_bssid)
    preferred = normalize_bssid(preferred_bssid)
    for wanted in (current, preferred):
        if wanted:
            match = next((item for item in usable if _candidate_key(item) == wanted), None)
            if match:
                return dict(match)

    return dict(min(
        usable,
        key=lambda item: (-_number(item.get("signal_dbm"), -200),
                          int(item.get("freq") or 0), _candidate_key(item)),
    ))


def wpa_network_block(ssid, bssid="", frequencies=()):
    """Build a deterministic open-network wpa_supplicant network block."""
    if not isinstance(ssid, str) or not ssid or "\x00" in ssid:
        raise ValueError("Invalid wireless SSID")
    lines = [
        "network={",
        "    ssid=" + ssid.encode("utf-8").hex(),
        "    key_mgmt=NONE",
    ]
    normalized = normalize_bssid(bssid)
    if bssid and not normalized:
        raise ValueError("Invalid wireless BSSID")
    if normalized:
        lines.append("    bssid=" + normalized)
    unique_freqs = sorted({int(value) for value in frequencies if int(value) > 0})
    if unique_freqs:
        lines.append("    scan_freq=" + " ".join(str(value) for value in unique_freqs))
    lines.append("}")
    return "\n".join(lines) + "\n"


class WifiSession:
    """Small state machine for a DHCP-backed campus Wi-Fi association.

    A working link stays on its AP. Failed attempts eventually cool down
    its BSSID. An association and a lease never stand in for Portal status.
    """

    def __init__(
        self,
        ssid,
        interface,
        preferred_bssid="",
        reconnect_delay=DEFAULT_RECONNECT_DELAY,
        failure_cooldown=DEFAULT_FAILURE_COOLDOWN,
        failure_limit=DEFAULT_FAILURE_LIMIT,
        clock=None,
        preferred_freqs=(),
        strict_freqs=False,
    ):
        if not isinstance(ssid, str) or not ssid or "\x00" in ssid:
            raise ValueError("Invalid wireless SSID")
        if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
            raise ValueError("Invalid wireless interface")
        self.ssid = ssid
        self.interface = interface
        self.preferred_bssid = normalize_bssid(preferred_bssid)
        if preferred_bssid and not self.preferred_bssid:
            raise ValueError("Invalid preferred wireless BSSID")
        self.preferred_freqs = tuple(sorted({int(f) for f in preferred_freqs if int(f) > 0}))
        self.strict_freqs = bool(strict_freqs)
        self.reconnect_delay = max(0.0, float(reconnect_delay))
        self.failure_cooldown = max(0.0, float(failure_cooldown))
        self.failure_limit = max(1, int(failure_limit))
        self.clock = clock or time.monotonic
        self.state = "disconnected"
        self.bssid = ""
        self.freq = None
        self.signal_dbm = None
        self.lease = {}
        self.last_change = self.clock()
        self.last_loss = None
        self.failures = {}
        self.identity = None
        self.generation = 0

    def _state(self, state, now):
        if self.state != state:
            self.state = state
            self.last_change = now

    def _now(self, value=None):
        return self.clock() if value is None else float(value)

    def observe_link(self, link, lease=None, now=None):
        now = self._now(now)
        if not isinstance(link, dict) or link.get("ssid") != self.ssid:
            self.observe_loss(now, "wrong_ssid")
            return self.state
        bssid = normalize_bssid(link.get("bssid"))
        if not bssid:
            self.observe_loss(now, "missing_bssid")
            return self.state
        self.bssid = bssid
        self.freq = int(link["freq"]) if link.get("freq") else None
        self.signal_dbm = _number(link.get("signal_dbm"))
        self.lease = dict(lease) if lease_ready(lease) else {}
        identity = (
            self.interface, link.get("ifindex"), bssid, self.lease.get("ipv4"),
            self.lease.get("gateway"),
        )
        changed = identity != self.identity
        if changed:
            self.identity = identity
            self.generation += 1
        if changed or self.state != "online":
            self._state("leased" if self.lease else "associated", now)
        self.last_loss = None
        return self.state

    def observe_loss(self, now=None, reason="link_lost"):
        now = self._now(now)
        if self.last_loss is None:
            self.last_loss = now
        if self.identity is not None:
            self.identity = None
            self.generation += 1
        self._state("degraded", now)
        self.lease = {}
        return {"state": self.state, "reason": reason}

    def observe_portal(self, generation, online, now=None):
        if generation != self.generation or not self.lease:
            return False
        self._state("online" if online else "leased", self._now(now))
        return True

    def mark_attempt(self, bssid, now=None):
        now = self._now(now)
        key = normalize_bssid(bssid)
        if not key:
            raise ValueError("Invalid attempt BSSID")
        previous = self.failures.get(key, {})
        count = previous.get("count", 0)
        if count >= self.failure_limit and now - previous["at"] >= self.failure_cooldown:
            count = 0
        self.failures[key] = {"count": count + 1, "at": now}

    def mark_success(self, bssid):
        key = normalize_bssid(bssid)
        if key:
            self.failures.pop(key, None)

    def cool_down(self, bssid, now=None):
        key = normalize_bssid(bssid)
        if not key:
            raise ValueError("Invalid attempt BSSID")
        self.failures[key] = {"count": self.failure_limit, "at": self._now(now)}

    def blocked_bssids(self, now=None):
        now = self._now(now)
        return {
            key for key, item in self.failures.items()
            if item["count"] >= self.failure_limit and now - item["at"] < self.failure_cooldown
        }

    def reconnect_due(self, now=None):
        if self.state not in ("degraded", "disconnected"):
            return False
        if self.last_loss is None:
            return True
        return self._now(now) - self.last_loss >= self.reconnect_delay

    def reconnect_plan(self, candidates, now=None):
        now = self._now(now)
        if not self.reconnect_due(now):
            return None
        usable = [item for item in candidates if item.get("ssid", self.ssid) == self.ssid]
        chosen = select_candidate(
            usable,
            current_bssid=self.bssid,
            preferred_bssid=self.preferred_bssid,
            blocked_bssids=self.blocked_bssids(now),
            preferred_freqs=self.preferred_freqs,
            strict_freqs=self.strict_freqs,
        )
        if not chosen:
            return {"action": "scan", "interface": self.interface, "ssid": self.ssid}
        return {
            "action": "associate",
            "interface": self.interface,
            "ssid": self.ssid,
            "bssid": chosen["bssid"],
            "freq": chosen["freq"],
        }

