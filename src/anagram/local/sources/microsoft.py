"""Shared Microsoft Graph helpers: response classification, link/download
validation, and `MicrosoftApi`.

Security invariants:
- OAuth Bearer tokens go ONLY to `graph.microsoft.com` (enforced by
  `CredentialStore` + `MICROSOFT.api_hosts`).
- `@odata.nextLink` and `@odata.deltaLink` are validated to `https://graph.microsoft.com`.
- Pre-signed OneDrive download URLs (`@microsoft.graph.downloadUrl`) are
  fetched via `download_presigned()` with ZERO `Authorization` header, strict
  HTTPS + non-IP + Microsoft storage host-suffix validation, backoff/status
  classification, and bounded response size.
"""

from __future__ import annotations

import ipaddress
import urllib.parse

from anagram.local.sources.http import (
    GONE,
    OK,
    PERMISSION,
    RETRY,
    HttpResponse,
    RateLimiter,
    SourceFault,
    call_with_backoff,
    classify_status,
)

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_HOST = "graph.microsoft.com"

# Strict dot-prefixed host suffixes accepted for token-free pre-signed
# OneDrive / SharePoint content downloads.
_MS_DOWNLOAD_SUFFIXES = (
    ".sharepoint.com",
    ".1drv.com",
    ".livefilestore.com",
    ".onedrive.com",
    ".svc.ms",
    ".microsoftpersonalcontent.com",
)


def classify_microsoft(resp: HttpResponse) -> str:
    """Classify Microsoft Graph HTTP responses (`410` -> `GONE` for expired
    delta links, `429`/`503` -> `RETRY`, `401` -> `AUTH`, `403` -> `PERMISSION`)."""
    if resp.status == 410:
        return GONE
    if resp.status == 403:
        return PERMISSION
    if resp.status in (429, 503):
        return RETRY
    return classify_status(resp)


def _safe_port(parts: urllib.parse.SplitResult) -> int | None:
    try:
        return parts.port
    except ValueError:
        raise SourceFault("unknown", "refused invalid URL port") from None


def check_graph_link(url: str) -> str:
    """Validate an `@odata.nextLink` or `@odata.deltaLink` before following or
    storing it in a cursor. Must be `https://graph.microsoft.com/...`."""
    if not isinstance(url, str) or not url:
        raise SourceFault("unknown", "missing Microsoft Graph link")
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    port = _safe_port(parts)
    if (
        parts.scheme != "https"
        or host != GRAPH_HOST
        or port not in (None, 443)
        or parts.username is not None
        or parts.password is not None
    ):
        raise SourceFault("unknown", "refused unexpected Microsoft Graph link host")
    return url


def check_download_url(url: str) -> str:
    """Validate a pre-signed OneDrive download URL against SSRF: HTTPS only,
    standard port, no credentials, non-IP literal, and Microsoft storage host."""
    if not isinstance(url, str) or not url:
        raise SourceFault("not_found", "missing download URL")
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    port = _safe_port(parts)
    if (
        parts.scheme != "https"
        or not host
        or host.startswith(".")
        or ".." in host
        or port not in (None, 443)
        or parts.username is not None
        or parts.password is not None
    ):
        raise SourceFault("unknown", "refused invalid download URL")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise SourceFault("unknown", "refused IP-literal download URL")
    if host != GRAPH_HOST and not any(
        host.endswith(sfx) and len(host) > len(sfx) for sfx in _MS_DOWNLOAD_SUFFIXES
    ):
        raise SourceFault("unknown", "refused untrusted download host")
    return url


class MicrosoftApi:
    """Calls of one Microsoft account through `CredentialStore`."""

    def __init__(self, creds, account_id: str, limiter: RateLimiter | None = None) -> None:
        self.creds = creds
        self.account_id = account_id
        self.limiter = limiter
        acct = creds.account(account_id)
        if acct is None:
            raise SourceFault("auth_expired", "the account is not there")
        self.email = acct.label if "@" in acct.label else None

    @classmethod
    def open(cls, ctx, account_id: str, limiter: RateLimiter | None = None) -> MicrosoftApi:
        creds = getattr(ctx, "credentials", None) if ctx is not None else None
        if creds is None:
            raise SourceFault("auth_expired", "no credential store")
        return cls(creds, account_id, limiter)

    def get(
        self,
        url: str,
        params: dict | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
        check_graph_link(url)
        return self.creds.request(
            self.account_id,
            "GET",
            url,
            headers=headers,
            classify=classify_microsoft,
            limiter=self.limiter,
        )

    def json(
        self,
        url: str,
        params: dict | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> dict:
        body = self.get(url, params, headers=headers).json()
        if not isinstance(body, dict):
            raise SourceFault("unknown", "the answer is not a JSON object")
        return body

    def download_presigned(self, url: str, *, max_bytes: int) -> bytes:
        """Download bytes from a pre-signed OneDrive URL with ZERO Authorization
        header, strict host validation, backoff, and response size cap."""
        safe_url = check_download_url(url)
        resp = call_with_backoff(
            self.creds.http,
            "GET",
            safe_url,
            {},
            None,
            limiter=self.limiter,
            classify=classify_microsoft,
            clock=self.creds.clock,
            reauth=None,
        )
        if classify_microsoft(resp) != OK:
            raise SourceFault("unknown", "download failed", status=resp.status)
        if len(resp.body) > max_bytes:
            raise SourceFault("too_large", "the file is larger than the limit")
        return resp.body
