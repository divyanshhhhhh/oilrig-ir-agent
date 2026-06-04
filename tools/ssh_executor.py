import os
import shlex
import ipaddress
import logging
import subprocess
from typing import Any

from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / "config" / ".env")

logger = logging.getLogger("ir_agent.firewall")

NFTABLES_BLOCK_CHAIN = os.getenv("NFTABLES_BLOCK_CHAIN", "FORWARD")
NFT_USE_SUDO = os.getenv("NFT_USE_SUDO", "true").lower() == "true"
NFT_FAMILY = os.getenv("NFT_FAMILY", "inet")
NFT_TABLE = os.getenv("NFT_TABLE", "filter")


class SSHExecutor:
    def __init__(self):
        self.chain = NFTABLES_BLOCK_CHAIN
        self.family = NFT_FAMILY
        self.table = NFT_TABLE

    def _validate_ip(self, ip: str) -> str:
        try:
            return str(ipaddress.ip_address(ip))
        except ValueError as e:
            raise ValueError(f"Invalid IP address: {ip}") from e

    def _run_local(self, args: list[str], dry_run: bool = True) -> dict:
        cmd = (["sudo"] if NFT_USE_SUDO else []) + args
        cmd_str = " ".join(shlex.quote(x) for x in cmd)
        result = {
            "command": cmd_str,
            "stdout": "",
            "stderr": "",
            "exit_code": None,
            "dry_run": dry_run,
        }

        if dry_run:
            logger.info(f"[FIREWALL] DRY RUN: would execute: {cmd_str}")
            result["stdout"] = f"[DRY RUN] {cmd_str}"
            return result

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
            result["stdout"] = proc.stdout
            result["stderr"] = proc.stderr
            result["exit_code"] = proc.returncode
            logger.info(f"[FIREWALL] Executed: {cmd_str} -> exit {proc.returncode}")
        except Exception as e:
            result["stderr"] = str(e)
            result["exit_code"] = -1
            logger.error(f"[FIREWALL] Execute error: {e}")

        return result

    def execute(self, command: str, dry_run: bool = True) -> dict:
        # Keep method for compatibility, but do not allow arbitrary shell commands from LLM.
        # Only nft commands are permitted and are executed locally.
        parts = shlex.split(command)
        if not parts or parts[0] != "nft":
            return {
                "command": command,
                "stdout": "",
                "stderr": "Blocked non-nft command",
                "exit_code": -1,
                "dry_run": dry_run,
            }
        return self._run_local(parts, dry_run=dry_run)

    def _ensure_table_and_chain(self, dry_run: bool = True) -> dict:
        """Ensure nft family/table/chain exists before adding isolation rules."""
        create_table_args = ["nft", "add", "table", self.family, self.table]
        create_chain_args = [
            "nft", "add", "chain", self.family, self.table, self.chain,
            "{", "type", "filter", "hook", "forward", "priority", "0", ";", "policy", "accept", ";", "}",
        ]

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "actions": [
                    "check table exists",
                    "check chain exists",
                    "create table if missing",
                    "create chain if missing",
                ],
                "commands": [
                    " ".join(create_table_args),
                    " ".join(create_chain_args),
                ],
            }

        # Check table
        table_check = self._run_local(["nft", "list", "table", self.family, self.table], dry_run=False)
        if table_check.get("exit_code") != 0:
            table_create = self._run_local(create_table_args, dry_run=False)
            if table_create.get("exit_code") != 0:
                return {
                    "ok": False,
                    "error": "failed to create nft table",
                    "table_create": table_create,
                }

        # Check chain
        chain_check = self._run_local(["nft", "list", "chain", self.family, self.table, self.chain], dry_run=False)
        if chain_check.get("exit_code") != 0:
            chain_create = self._run_local(create_chain_args, dry_run=False)
            if chain_create.get("exit_code") != 0:
                return {
                    "ok": False,
                    "error": "failed to create nft chain",
                    "chain_create": chain_create,
                }

        return {"ok": True, "dry_run": False}

    def isolate_host(self, victim_ip: str, dry_run: bool = True) -> dict:
        victim_ip = self._validate_ip(victim_ip)
        router_ip = "192.168.1.1"
        ensure = self._ensure_table_and_chain(dry_run=dry_run)
        if not ensure.get("ok"):
            logger.error(f"[FIREWALL] Failed to ensure nft table/chain: {ensure}")
            return {
                "command": "nft setup",
                "stdout": "",
                "stderr": str(ensure),
                "exit_code": -1,
                "dry_run": dry_run,
            }

        args = [
            "nft", "insert", "rule", self.family, self.table, self.chain,
            "ip", "saddr", victim_ip,
            "ip", "daddr", "!=", router_ip,
            "drop",
        ]
        logger.info(f"[FIREWALL] isolate_host({victim_ip})")
        return self._run_local(args, dry_run=dry_run)

    def lift_isolation(self, victim_ip: str, dry_run: bool = True) -> dict:
        victim_ip = self._validate_ip(victim_ip)
        list_args = ["nft", "list", "chain", self.family, self.table, self.chain]
        result = self._run_local(list_args, dry_run=dry_run)

        if dry_run:
            return result

        lines = result.get("stdout", "").split("\n")
        victim_prefix = f"ip saddr {victim_ip}"
        handle = None

        for line in lines:
            if victim_prefix in line and "drop" in line:
                parts = line.split("handle ")
                if len(parts) > 1:
                    try:
                        handle = parts[1].strip().split()[0]
                        break
                    except IndexError:
                        continue

        if handle:
            delete_args = ["nft", "delete", "rule", self.family, self.table, self.chain, "handle", handle]
            return self._run_local(delete_args, dry_run=dry_run)
        else:
            logger.warning(f"[FIREWALL] Could not find nftables rule handle for {victim_ip}")
            result["stderr"] = f"No rule found for {victim_ip}"
            return result

    def close(self):
        return None
