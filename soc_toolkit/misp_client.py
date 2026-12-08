import os
import requests


class MispClient:
    """Lightweight MISP Threat Intelligence REST API client."""

    def __init__(self, url: str = None, api_key: str = None, verify_ssl: bool = True):
        self.url = (url or os.environ.get("MISP_URL", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("MISP_API_KEY")
        self.verify_ssl = verify_ssl
        if not self.url or not self.api_key:
            raise RuntimeError("Set MISP_URL and MISP_API_KEY environment variables.")
        self.headers = {
            "Authorization": self.api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def list_events(self, limit: int = 20) -> list:
        resp = requests.get(
            f"{self.url}/events/index",
            headers=self.headers,
            params={"limit": limit},
            verify=self.verify_ssl,
            timeout=20,
        )
        resp.raise_for_status()
        return resp.json()

    def create_event(self, info: str, threat_level_id: int = 2, analysis: int = 0) -> dict:
        payload = {
            "Event": {
                "info": info,
                "threat_level_id": str(threat_level_id),
                "analysis": str(analysis),
            }
        }
        resp = requests.post(
            f"{self.url}/events/add",
            headers=self.headers,
            json=payload,
            verify=self.verify_ssl,
            timeout=20,
        )
        resp.raise_for_status()
        return resp.json()
