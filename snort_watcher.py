from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any

from config import INTERFACE, POLL_INTERVAL_SEC, SNORT_ALERT_LOG
from storage import save_alert


SEVERITY_BY_SID = {
    "1000001": 1,
    "112": 2,
}

SEVERITY_BY_SIGNATURE = {
    "dos tcp syn flood to raspberry pi": 1,
    "arp_spoof": 2,
}


def _to_int(val: Any, default: int = 3) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _severity_from_rule(rule_str: str, fallback: int = 3) -> int:
    if not rule_str:
        return fallback
    parts = str(rule_str).split(":")
    if len(parts) > 1:
        sid = parts[1]
        if sid in SEVERITY_BY_SID:
            return SEVERITY_BY_SID[sid]
    return fallback


def _severity_from_signature(signature: str, fallback: int = 3) -> int:
    s = signature.lower()
    for key, sev in SEVERITY_BY_SIGNATURE.items():
        if key in s:
            return sev
    return fallback


def _extract_ip(
    data: dict[str, Any],
    addr_keys: tuple[str, ...],
    ap_keys: tuple[str, ...],
) -> str:
    for k in addr_keys:
        if data.get(k):
            return str(data[k])
    for k in ap_keys:
        val = data.get(k)
        if val:
            return str(val)
    return "0.0.0.0"


def parse_snort_line(
    line: str,
    line_no: int,
    log_path: Path,
    iface: str,
) -> dict[str, Any] | None:
    clean = line.strip()
    if not clean:
        return None

    data = json.loads(clean)
    rule = data.get("rule") if isinstance(data.get("rule"), dict) else {}
    alert_obj = data.get("alert") if isinstance(data.get("alert"), dict) else {}

    signature = str(
        data.get("msg")
        or alert_obj.get("msg")
        or rule.get("msg")
        or data.get("signature")
        or "Snort Alert"
    )

    rule_str = str(
        data.get("rule")
        or alert_obj.get("rule")
        or rule.get("sid")
        or ""
    )

    explicit_priority = (
        data.get("priority")
        or alert_obj.get("priority")
        or rule.get("priority")
        or data.get("severity")
    )

    if explicit_priority is not None:
        severity = _to_int(explicit_priority, default=3)
    else:
        severity = _severity_from_rule(rule_str, fallback=3)
        if severity == 3:
            severity = _severity_from_signature(signature, fallback=3)

    src_ip = _extract_ip(data, ("src_addr", "src_ip"), ("src_ap",))
    dst_ip = _extract_ip(data, ("dst_addr", "dst_ip"), ("dst_ap",))

    return {
        "timestamp": str(
            data.get("timestamp")
            or data.get("time")
            or datetime.now(timezone.utc).isoformat()
        ),
        "iface": iface,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "proto": str(data.get("proto") or data.get("protocol") or "IP").upper(),
        "signature": signature,
        "severity": severity,
        "source": "snort",
        "evidence_ref": f"{log_path}#L{line_no}",
    }


def watch_snort_log(
    log_path: Path = SNORT_ALERT_LOG,
    iface: str = INTERFACE,
    poll_interval: float = POLL_INTERVAL_SEC,
) -> None:
    line_no = 0
    while True:
        if not log_path.exists():
            time.sleep(poll_interval)
            continue

        with log_path.open("r", encoding="utf-8", errors="replace") as f:

            for _ in f:
                line_no += 1

            while True:
                line = f.readline()
                if not line:
                    try:
                        if f.tell() > log_path.stat().st_size:
                            line_no = 0
                            break
                    except OSError:
                        break
                    time.sleep(poll_interval)
                    continue

                line_no += 1
                try:
                    parsed = parse_snort_line(line, line_no, log_path, iface)
                    if parsed:
                        save_alert(parsed)
                        print(
                            f"[ALERT] {parsed['src_ip']} -> {parsed['dst_ip']} | sev={parsed['severity']} | {parsed['signature']}"
                        )
                except json.JSONDecodeError:
                    print(f"[WARN] Error occured on JSON in #{line_no}")