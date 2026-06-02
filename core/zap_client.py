import time
from typing import Dict, List

import requests
from requests import exceptions as req_exc
from django.conf import settings


class ZapClientError(Exception):
    """Raised when communication with ZAP fails."""


class ZapClient:
    """Small wrapper around OWASP ZAP desktop API endpoints used by this project."""

    def __init__(self, base_url: str | None = None, api_key: str | None = None):
        self.base_url = (base_url or settings.ZAP_BASE_URL).rstrip('/')
        self.api_key = api_key if api_key is not None else settings.ZAP_API_KEY
        self.verify_ssl = getattr(settings, 'ZAP_VERIFY_SSL', True)
        self.request_timeout = getattr(settings, 'ZAP_REQUEST_TIMEOUT', 45)

    def _request(self, path: str, params: Dict | None = None) -> Dict:
        query = dict(params or {})
        if self.api_key:
            query['apikey'] = self.api_key

        url = f"{self.base_url}{path}"
        try:
            response = requests.get(
                url,
                params=query,
                timeout=self.request_timeout,
                verify=self.verify_ssl,
            )
            response.raise_for_status()
            return response.json()
        except req_exc.HTTPError as exc:
            body = exc.response.text[:240] if exc.response is not None else ''
            raise ZapClientError(
                f"ZAP API returned HTTP {exc.response.status_code if exc.response is not None else 'error'} for {path}. {body}"
            ) from exc
        except req_exc.SSLError as exc:
            raise ZapClientError(
                f"SSL error when connecting to ZAP at {self.base_url}. "
                "If using local ZAP HTTPS with a self-signed certificate, set ZAP_VERIFY_SSL=false. "
                f"Details: {exc}"
            ) from exc
        except req_exc.ConnectionError as exc:
            raise ZapClientError(
                f"Could not reach ZAP at {self.base_url}. "
                "Ensure ZAP is running, API is enabled, and try https://127.0.0.1:8080 as ZAP_BASE_URL. "
                f"Details: {exc}"
            ) from exc
        except req_exc.Timeout as exc:
            raise ZapClientError(
                f"Connection to ZAP at {self.base_url} timed out. Details: {exc}"
            ) from exc
        except req_exc.RequestException as exc:
            raise ZapClientError(
                f"Unexpected request error while contacting ZAP at {self.base_url}. Details: {exc}"
            ) from exc
        except ValueError as exc:
            raise ZapClientError("Invalid JSON response received from ZAP API.") from exc

    def start_active_scan(self, target_url: str) -> str:
        # ZAP active scan requires the URL to exist in the Sites Tree first.
        self._request('/JSON/core/action/accessUrl/', {'url': target_url, 'followRedirects': 'true'})

        data = self._request('/JSON/ascan/action/scan/', {'url': target_url, 'recurse': 'true'})
        scan_id = data.get('scan')
        if scan_id is None:
            raise ZapClientError(data.get('message', 'Failed to start ZAP active scan.'))
        return str(scan_id)

    def get_scan_status(self, scan_id: str | None = None) -> int:
        params = {'scanId': scan_id} if scan_id is not None else None
        data = self._request('/JSON/ascan/view/status/', params)
        status = data.get('status')
        if status is None:
            raise ZapClientError('Could not read scan status from ZAP API.')
        return int(status)

    def fetch_alerts(self, target_url: str) -> List[Dict]:
        alerts: List[Dict] = []
        start = 0
        chunk_size = 500

        while True:
            data = self._request(
                '/JSON/core/view/alerts/',
                {'baseurl': target_url, 'start': start, 'count': chunk_size},
            )
            batch = data.get('alerts', [])
            alerts.extend(batch)
            if len(batch) < chunk_size:
                break
            start += chunk_size

        return alerts

    @staticmethod
    def summarize_alerts(alerts: List[Dict]) -> Dict[str, int]:
        severity_counts = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for alert in alerts:
            risk = str(alert.get('risk', '')).strip().upper()
            if risk in ('INFORMATIONAL', 'INFO'):
                key = 'INFO'
            elif risk in severity_counts:
                key = risk
            else:
                key = 'INFO'
            severity_counts[key] += 1
        return severity_counts

    @staticmethod
    def summarize_issue_types(alerts: List[Dict]) -> List[Dict]:
        """Group alerts by (severity + alert name) for user-friendly findings."""
        grouped: Dict[tuple, int] = {}
        for alert in alerts:
            risk = str(alert.get('risk', '')).strip().upper()
            if risk in ('INFORMATIONAL', 'INFO'):
                severity = 'INFO'
            elif risk in ('HIGH', 'MEDIUM', 'LOW'):
                severity = risk
            else:
                severity = 'INFO'

            issue_name = str(alert.get('alert', '')).strip() or 'General finding'
            key = (severity, issue_name)
            grouped[key] = grouped.get(key, 0) + 1

        rows = [
            {'severity': severity, 'issue_name': issue_name, 'issue_count': issue_count}
            for (severity, issue_name), issue_count in grouped.items()
        ]
        rows.sort(key=lambda r: (-r['issue_count'], r['severity'], r['issue_name']))
        return rows

    def run_scan_and_collect(self, target_url: str, timeout_seconds: int = 600, poll_seconds: int = 2) -> Dict:
        # 1) Start active scan
        scan_id = self.start_active_scan(target_url)

        # 2) Poll until completion (or timeout)
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            status = self.get_scan_status(scan_id)
            if status >= 100:
                break
            time.sleep(poll_seconds)
        else:
            raise ZapClientError('ZAP scan timed out before completion.')

        # 3) Pull alerts and convert to severity buckets
        alerts = self.fetch_alerts(target_url)
        severity_counts = self.summarize_alerts(alerts)
        issue_types = self.summarize_issue_types(alerts)

        return {
            'scan_id': scan_id,
            'alerts': alerts,
            'severity_counts': severity_counts,
            'issue_types': issue_types,
            'total_issues': len(alerts),
        }

    def get_version(self) -> str:
        data = self._request('/JSON/core/view/version/')
        version = data.get('version')
        if not version:
            raise ZapClientError('Could not read ZAP version from API response.')
        return str(version)
