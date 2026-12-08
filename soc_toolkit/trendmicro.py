import os
import requests


class TrendMicroClient:
    """Client for Trend Micro Vision One Sandbox and Workbench Alerts APIs."""

    def __init__(self, base_url: str = None, token: str = None):
        self.base_url = (base_url or os.environ.get("TRENDMICRO_API_URL", "https://api.xdr.trendmicro.com")).rstrip("/")
        self.token = token or os.environ.get("TRENDMICRO_API_TOKEN")
        if not self.token:
            raise RuntimeError("Set TRENDMICRO_API_TOKEN environment variable.")
        self.headers = {"Authorization": f"Bearer {self.token}"}

    def list_workbench_alerts(self, limit: int = 20) -> dict:
        url = f"{self.base_url}/v3.0/workbench/alerts"
        resp = requests.get(url, headers=self.headers, params={"top": limit}, timeout=20)
        resp.raise_for_status()
        return resp.json()

    def submit_file_to_sandbox(self, file_path: str) -> dict:
        url = f"{self.base_url}/v3.0/sandbox/files/analyze"
        with open(file_path, "rb") as f:
            resp = requests.post(url, headers=self.headers, files={"file": f}, timeout=30)
        resp.raise_for_status()
        return resp.json()

    def get_sandbox_result(self, submission_id: str) -> dict:
        url = f"{self.base_url}/v3.0/sandbox/tasks/{submission_id}"
        resp = requests.get(url, headers=self.headers, timeout=20)
        resp.raise_for_status()
        return resp.json()
