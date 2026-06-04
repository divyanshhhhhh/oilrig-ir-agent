import os
import json
import logging
from typing import Any

EVE_PATH = "/var/log/suricata/eve.json"
OFFSET_FILE = "/tmp/ir_agent_eve_offset.txt"
APT34_SIGS = {"APT34", "OILRIG", "BEACON", "C2", "EXFIL", "UPLOAD", "TOOL", "DOWNLOAD", "INGRESS"}

logger = logging.getLogger("ir_agent.suricata")


def _read_offset() -> int:
    try:
        with open(OFFSET_FILE, "r") as f:
            return int(f.read().strip())
    except (FileNotFoundError, ValueError):
        return 0


def _write_offset(offset: int):
    try:
        with open(OFFSET_FILE, "w") as f:
            f.write(str(offset))
    except Exception as e:
        logger.warning(f"[Suricata] Could not write offset: {e}")


def get_new_alerts(max_events: int = 500) -> list[dict]:
    offset = _read_offset()
    events = []

    try:
        with open(EVE_PATH, "r") as f:
            f.seek(offset)
            for line in f:
                if len(events) >= max_events:
                    break
                try:
                    event = json.loads(line.strip())
                    events.append(event)
                except json.JSONDecodeError:
                    continue

            new_offset = f.tell()
            _write_offset(new_offset)
    except FileNotFoundError:
        logger.warning(f"[Suricata] EVE file not found: {EVE_PATH}")
        return []
    except Exception as e:
        logger.error(f"[Suricata] Error reading EVE: {e}")
        return []

    return events


def get_alerts_for_ip(ip: str, last_n_lines: int = 20000) -> list[dict]:
    events = []
    matching = []

    try:
        with open(EVE_PATH, "r") as f:
            f.seek(0, 2)
            file_size = f.tell()
            seek_pos = max(0, file_size - (last_n_lines * 300))
            f.seek(seek_pos)

            for line in f:
                try:
                    event = json.loads(line.strip())
                    events.append(event)
                except json.JSONDecodeError:
                    continue

        for event in events:
            src_ip = event.get("src_ip", "")
            dest_ip = event.get("dest_ip", "")
            if src_ip == ip or dest_ip == ip:
                matching.append(event)

    except FileNotFoundError:
        logger.warning(f"[Suricata] EVE file not found: {EVE_PATH}")
        return []
    except Exception as e:
        logger.error(f"[Suricata] Error in get_alerts_for_ip: {e}")

    return matching[-100:]


def get_apt34_alerts(last_n_lines: int = 50000) -> list[dict]:
    events = []
    matching = []

    try:
        with open(EVE_PATH, "r") as f:
            f.seek(0, 2)
            file_size = f.tell()
            seek_pos = max(0, file_size - (last_n_lines * 300))
            f.seek(seek_pos)

            for line in f:
                try:
                    event = json.loads(line.strip())
                    events.append(event)
                except json.JSONDecodeError:
                    continue

        for event in events:
            alert_sig = event.get("alert", {}).get("signature", "") or ""
            if any(sig in alert_sig.upper() for sig in APT34_SIGS):
                matching.append(event)

    except FileNotFoundError:
        logger.warning(f"[Suricata] EVE file not found: {EVE_PATH}")
        return []
    except Exception as e:
        logger.error(f"[Suricata] Error in get_apt34_alerts: {e}")

    return matching[-200:]
