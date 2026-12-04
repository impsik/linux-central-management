from __future__ import annotations

import logging
import re
import time
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from ldap3 import ALL, AUTO_BIND_NONE, NTLM, Connection, Server, Tls
from ldap3.core.exceptions import LDAPAttributeError, LDAPException, LDAPSocketOpenError
from ldap3.core.results import (
    RESULT_BUSY,
    RESULT_INVALID_CREDENTIALS,
    RESULT_SIZE_LIMIT_EXCEEDED,
    RESULT_SUCCESS,
    RESULT_UNAVAILABLE,
)

from ..config import settings


_USER_RE = re.compile(r"^[A-Za-z0-9._@\\-]{1,128}$")
_LDAP_TIMEOUT = 5
_LDAP_RETRY_DELAY = 0.25
logger = logging.getLogger(__name__)


@dataclass
class ADAuthResult:
    username: str
    display_name: str | None = None
    email: str | None = None
    dn: str | None = None


def _fernet() -> Fernet:
    raw_key = getattr(settings, "mfa_encryption_key", None)
    if not raw_key:
        raise RuntimeError("MFA_ENCRYPTION_KEY is required to store Active Directory bind passwords")

    key = str(raw_key).strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] in {'"', "'"}:
        key = key[1:-1].strip()
    return Fernet(key.encode("utf-8"))


def encrypt_password(password: str) -> str:
    return _fernet().encrypt((password or "").encode("utf-8")).decode("utf-8")


def decrypt_password(token: str | None) -> str:
    if not token:
        return ""
    try:
        return _fernet().decrypt(str(token).encode("utf-8")).decode("utf-8")
    except InvalidToken as e:
        raise RuntimeError("Stored Active Directory bind password cannot be decrypted") from e


def normalize_username(username: str) -> str:
    value = (username or "").strip()
    if "\\" in value:
        value = value.rsplit("\\", 1)[-1].strip()
    if "@" in value:
        value = value.split("@", 1)[0].strip()
    if not value or not _USER_RE.match(value):
        raise ValueError("Invalid username or password")
    return value


def _escape_filter_value(value: str) -> str:
    return (
        value.replace("\\", r"\5c")
        .replace("*", r"\2a")
        .replace("(", r"\28")
        .replace(")", r"\29")
        .replace("\x00", r"\00")
    )


def _user_principal(username: str, domain: str | None, dn: str | None) -> str:
    domain = (domain or "").strip()
    if domain:
        return f"{username}@{domain}"
    if dn:
        return dn
    return username


def _server_from_uri(server_uri: str, use_ssl_default: bool) -> Server:
    raw = (server_uri or "").strip()
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    scheme = (parsed.scheme or "").lower()
    host = parsed.hostname or raw.split(":", 1)[0]
    if not host:
        raise RuntimeError("Active Directory server URI is invalid")
    use_ssl = True if scheme == "ldaps" else False if scheme == "ldap" else bool(use_ssl_default)
    port = parsed.port or (636 if use_ssl else 389)
    tls = Tls(validate=2) if use_ssl else None
    return Server(host, port=port, use_ssl=use_ssl, tls=tls, get_info=ALL, connect_timeout=_LDAP_TIMEOUT)


@contextmanager
def _bound_connection(server_uri: str, use_ssl: bool, principal: str, password: str, *, verify_user: bool = False):
    phase = "user bind" if verify_user else "directory lookup bind"
    options = {"authentication": NTLM} if verify_user and "\\" in principal else {}
    for attempt in range(2):
        # ldap3 caches failed addresses in the Server object. A retry needs a fresh one.
        server = _server_from_uri(server_uri, use_ssl)
        conn = Connection(server, user=principal, password=password, auto_bind=AUTO_BIND_NONE,
                          receive_timeout=_LDAP_TIMEOUT, **options)
        try:
            try:
                # The user connection only verifies the password. It needs no schema lookups.
                bound = conn.bind(read_server_info=not verify_user)
            except LDAPSocketOpenError as error:
                reason = type(error).__name__
            else:
                if bound:
                    yield conn
                    return
                code = (conn.result or {}).get("result")
                if verify_user and code == RESULT_INVALID_CREDENTIALS:
                    raise ValueError("Invalid username or password")
                reason = f"LDAP result {code}"
                if code not in (RESULT_BUSY, RESULT_UNAVAILABLE):
                    break
        finally:
            # Explicitly close the socket even if binding did not succeed.
            if not conn.closed:
                with suppress(LDAPException):
                    conn.unbind()
                if not conn.closed:
                    conn.strategy.close()
        if attempt == 0:
            logger.info("Active Directory %s will retry (%s)", phase, reason)
            time.sleep(_LDAP_RETRY_DELAY)
    logger.warning("Active Directory %s failed (%s)", phase, reason)
    raise RuntimeError("Active Directory is temporarily unavailable")


def _search_user(conn: Connection, base_dn: str, search_filter: str) -> None:
    # Generic LDAP directories, such as ForumSys/OpenLDAP, can reject AD-only
    # attributes in the requested attribute list. Prefer generic attributes
    # when the configured user filter is clearly not AD-specific.
    filter_lower = search_filter.lower()
    ad_specific_filter = any(
        attr in filter_lower for attr in ("samaccountname", "userprincipalname", "distinguishedname")
    )
    preferred_attrs = (
        ["distinguishedName", "displayName", "mail", "sAMAccountName", "userPrincipalName"]
        if ad_specific_filter
        else ["*", "+"]
    )
    fallback_attrs = ["*", "+"]
    try:
        ok = conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=preferred_attrs,
            size_limit=2,
        )
    except LDAPAttributeError:
        ok = conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=fallback_attrs,
            size_limit=2,
        )
    code = (conn.result or {}).get("result")
    if code not in (RESULT_SUCCESS, RESULT_SIZE_LIMIT_EXCEEDED):
        logger.warning("Active Directory lookup search failed (LDAP result %s)", code)
        raise RuntimeError("Active Directory is temporarily unavailable")
    if not ok or code == RESULT_SIZE_LIMIT_EXCEEDED or len(conn.entries) != 1:
        raise ValueError("Invalid username or password")


def authenticate_ad(settings_row, username: str, password: str) -> ADAuthResult:
    if not bool(getattr(settings_row, "ad_enabled", False)):
        raise ValueError("Active Directory login is disabled")

    username_norm = normalize_username(username)
    if not password:
        raise ValueError("Invalid username or password")

    server_uri = (getattr(settings_row, "ad_server_uri", None) or "").strip()
    base_dn = (getattr(settings_row, "ad_base_dn", None) or "").strip()
    bind_dn = (getattr(settings_row, "ad_bind_dn", None) or "").strip()
    user_filter = (getattr(settings_row, "ad_user_filter", None) or "(sAMAccountName={username})").strip()
    if not server_uri or not base_dn or not bind_dn:
        raise RuntimeError("Active Directory settings are incomplete")
    if "{username}" not in user_filter:
        raise RuntimeError("AD user filter must contain {username}")

    bind_password = decrypt_password(getattr(settings_row, "ad_bind_password_enc", None))
    if not bind_password:
        raise RuntimeError("Active Directory bind password is not configured")

    use_ssl = bool(getattr(settings_row, "ad_use_ssl", True))
    search_filter = user_filter.replace("{username}", _escape_filter_value(username_norm))

    try:
        with _bound_connection(server_uri, use_ssl, bind_dn, bind_password) as conn:
            _search_user(conn, base_dn, search_filter)
            entry = conn.entries[0]
            dn = str(getattr(entry, "distinguishedName", "") or entry.entry_dn or "").strip()
            display_name = str(getattr(entry, "displayName", "") or getattr(entry, "cn", "") or "").strip() or None
            email = str(getattr(entry, "mail", "") or "").strip() or None

        principal = _user_principal(username_norm, getattr(settings_row, "ad_domain", None), dn)
        with _bound_connection(server_uri, use_ssl, principal, password, verify_user=True):
            pass
    except LDAPException as e:
        logger.warning("Active Directory operation failed (%s)", type(e).__name__)
        raise RuntimeError("Active Directory is temporarily unavailable") from e

    return ADAuthResult(username=username_norm, display_name=display_name, email=email, dn=dn)
