import os
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / "config" / ".env")

logger = logging.getLogger("ir_agent.wazuh")

INDEXER_URL = os.getenv("WAZUH_INDEXER_URL", "https://localhost:9200")
INDEXER_USER = os.getenv("WAZUH_INDEXER_USER", "admin")
INDEXER_PASSWORD = os.getenv("WAZUH_INDEXER_PASSWORD", "")
INDEXER_VERIFY = os.getenv("WAZUH_INDEXER_VERIFY", "false").lower() == "true"

MANAGER_URL = os.getenv("WAZUH_API_URL", "https://127.0.0.1:55000")
MANAGER_USER = os.getenv("WAZUH_USER", "wazuh")
MANAGER_PASSWORD = os.getenv("WAZUH_PASSWORD", "")
MANAGER_VERIFY = os.getenv("WAZUH_VERIFY_SSL", "false").lower() == "true"


class WazuhIndexer:
    def __init__(self):
        self.url = INDEXER_URL
        self.user = INDEXER_USER
        self.password = INDEXER_PASSWORD
        self.verify = INDEXER_VERIFY

    def _search(self, query: dict, index: str = "wazuh-alerts*", size: int = 100) -> list[dict]:
        url = f"{self.url}/{index}/_search"
        try:
            response = requests.get(
                url,
                auth=(self.user, self.password),
                json=query,
                verify=self.verify,
                timeout=30,
                headers={"Content-Type": "application/json"},
            )
            if response.status_code == 200:
                data = response.json()
                hits = data.get("hits", {}).get("hits", [])
                return [hit["_source"] for hit in hits]
            else:
                logger.warning(f"[Indexer] Search failed: {response.status_code} {response.text[:200]}")
                return []
        except Exception as e:
            logger.error(f"[Indexer] Search error: {e}")
            return []

    def get_alerts(
        self,
        rule_ids: list[int] | None = None,
        agent_name: str | None = None,
        limit: int = 100,
        minutes: int | None = None,
    ) -> list[dict]:
        must_clauses = []

        if rule_ids:
            must_clauses.append({"terms": {"rule.id": [str(r) for r in rule_ids]}})

        if agent_name:
            must_clauses.append({"term": {"agent.name": agent_name}})

        if minutes:
            since = (datetime.utcnow() - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S")
            must_clauses.append({"range": {"@timestamp": {"gte": since}}})

        query = {
            "size": limit,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {
                "bool": {
                    "must": must_clauses if must_clauses else [{"match_all": {}}]
                }
            },
        }

        return self._search(query, size=limit)

    def get_alerts_by_host(self, host: str, last_n: int = 50) -> list[dict]:
        return self.get_alerts(agent_name=host, limit=last_n)

    def get_alerts_by_rule(self, rule_ids: list[int], minutes: int = 10) -> list[dict]:
        return self.get_alerts(rule_ids=rule_ids, minutes=minutes)


class WazuhManager:
    def __init__(self):
        self.base_url = MANAGER_URL
        self.user = MANAGER_USER
        self.password = MANAGER_PASSWORD
        self.verify = MANAGER_VERIFY
        self.token = None
        self.token_expiry = None

    def _get_token(self) -> str:
        if self.token and self.token_expiry and datetime.utcnow() < self.token_expiry:
            return self.token

        auth_url = f"{self.base_url}/security/user/authenticate"
        try:
            response = requests.post(
                auth_url,
                auth=(self.user, self.password),
                verify=self.verify,
                timeout=10,
            )
            if response.status_code == 200:
                data = response.json()
                self.token = data["data"]["token"]
                self.token_expiry = datetime.utcnow() + timedelta(minutes=14)
                logger.info("[Manager] JWT token obtained")
                return self.token
            else:
                raise RuntimeError(f"Auth failed: {response.status_code}")
        except Exception as e:
            logger.error(f"[Manager] Auth error: {e}")
            raise

    def _request(self, method: str, path: str, json_data: dict | None = None) -> dict:
        token = self._get_token()
        url = f"{self.base_url}{path}"
        headers = {"Authorization": f"Bearer {token}"}

        try:
            response = requests.request(
                method, url, json=json_data, headers=headers, verify=self.verify, timeout=30
            )
            if response.status_code == 200:
                return response.json()
            else:
                logger.warning(f"[Manager] {method} {path} -> {response.status_code}")
                return {"error": response.text}
        except Exception as e:
            logger.error(f"[Manager] Request error: {e}")
            return {"error": str(e)}

    def trigger_active_response(
        self,
        agent_id: str,
        command: str,
        arguments: list[str] | None = None,
        alert: dict | None = None,
    ) -> dict:
        payload = {"command": command, "agents": [agent_id]}
        if arguments:
            payload["arguments"] = arguments
        if alert:
            payload["alert"] = alert
        return self._request("POST", "/active-response", json_data=payload)

    def get_agents(self) -> list[dict]:
        result = self._request("GET", "/agents?limit=100")
        if "data" in result and "affected_items" in result["data"]:
            return result["data"]["affected_items"]
        return []


WazuhAPI = WazuhIndexer
