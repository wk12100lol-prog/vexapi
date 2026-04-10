from __future__ import annotations

from pathlib import Path
from typing import Any

import requests


class VexApiClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.token: str | None = None

    def register(self, username: str, password: str, screenshot_path: str) -> dict[str, Any]:
        with Path(screenshot_path).open("rb") as f:
            files = {"screenshot": (Path(screenshot_path).name, f, "application/octet-stream")}
            data = {"username": username, "password": password}
            r = requests.post(f"{self.base_url}/api/register", data=data, files=files, timeout=30)
        return self._json(r)

    def login(self, username: str, password: str) -> dict[str, Any]:
        r = requests.post(
            f"{self.base_url}/api/login",
            json={"username": username, "password": password},
            timeout=20,
        )
        data = self._json(r)
        if data.get("ok") and data.get("token"):
            self.token = data["token"]
        return data

    def status(self) -> dict[str, Any]:
        r = requests.get(f"{self.base_url}/api/status", headers=self._headers(), timeout=20)
        return self._json(r)

    def upload_screenshot(self, screenshot_path: str) -> dict[str, Any]:
        with Path(screenshot_path).open("rb") as f:
            files = {"screenshot": (Path(screenshot_path).name, f, "application/octet-stream")}
            r = requests.post(
                f"{self.base_url}/api/upload-screenshot",
                files=files,
                headers=self._headers(),
                timeout=30,
            )
        return self._json(r)

    def downloads(self) -> dict[str, Any]:
        r = requests.get(f"{self.base_url}/api/downloads", headers=self._headers(), timeout=20)
        return self._json(r)

    def _headers(self) -> dict[str, str]:
        if not self.token:
            return {}
        return {"Authorization": f"Bearer {self.token}"}

    @staticmethod
    def _json(response: requests.Response) -> dict[str, Any]:
        try:
            data = response.json()
        except Exception:
            data = {"ok": False, "error": "invalid_json", "status_code": response.status_code}
        if "status_code" not in data:
            data["status_code"] = response.status_code
        return data

