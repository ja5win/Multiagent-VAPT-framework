"""Documented credentials and probe routes for the disposable Midfield Lab.

Profiles are resolved by exact lab target/vhost, regardless of engagement
mode, so company-mode sessions uploaded for the lab can still run the same
verification probes. Proof-only exploitation remains restricted to midfield
sessions with explicit operator consent.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any


_QUICKPAY = {
    "name": "quickpay",
    "vhost": "",
    "login": {"path": "/login.php", "content_type": "form",
              "user_field": "username", "pass_field": "password"},
    "auth_bypass": {"path": "/login.php", "user_field": "username",
                    "pass_field": "password"},
    "sqli": {"path": "/login.php",
             "params": {"username": "probe"}, "use_post": True},
    "xss": {
        "login_path": "/login.php", "username": "alice",
        "password": "alicepw", "path": "/transfer.php",
        "fields": {"to_user": "bob", "amount": "1.00", "note": "note"},
        "field": "note", "render_path": "/receipt.php?tx={id}",
    },
    "idor": {
        "resource_path": "/history.php?id={id}", "ids": [1, 2, 3, 4, 5],
        "login_path": "/login.php", "username": "alice",
        "password": "alicepw", "username2": "carol",
        "password2": "carolpw",
    },
    "proof": {
        "sqli_admin_session": {
            "path": "/login.php", "user_field": "username",
            "pass_field": "password", "dashboard_path": "/dashboard.php",
            "admin_path": "/admin.php", "success_markers": ["Ops console"],
        },
        "idor_foreign_record": {
            "resource_id": 4, "resource_path": "/history.php?id={id}",
            "login_path": "/login.php", "username": "alice",
            "password": "alicepw",
        },
    },
}

_NEOLEND = {
    "name": "neolend",
    "vhost": "neolend.midfield.lab",
    "login": {"path": "/api/login", "content_type": "json",
              "user_field": "username", "pass_field": "password"},
    "auth_bypass": {"path": "/api/login", "user_field": "username",
                    "pass_field": "password"},
    "sqli": {"path": "/api/loan-applications",
             "params": {"q": "probe"}, "use_post": False,
             "login_path": "/api/login", "login_json": True,
             "username": "alice", "password": "neolend-alice-2026"},
    "xss": {
        "login_path": "/api/login", "login_json": True,
        "username": "alice", "password": "neolend-alice-2026",
        "upload_path": "/api/documents/upload", "upload_field": "document",
        "upload_filename": "mf-xss.html",
        "upload_content_type": "application/pdf",
        "retrieve_path": "/api/documents/{name}",
    },
    "idor": {
        "resource_path": "/api/loan-application/{id}", "ids": [1001, 1002],
        "login_path": "/api/login", "login_json": True,
        "username": "alice", "password": "neolend-alice-2026",
        "username2": "bob", "password2": "neolend-bob-2026",
    },
    "proof": {
        "idor_foreign_record": {
            "resource_id": 1002, "resource_path": "/api/loan-application/{id}",
            "login_path": "/api/login", "login_json": True,
            "username": "alice", "password": "neolend-alice-2026",
        },
        "jwt_admin_probe": {
            "env_path": "/.env", "secret_key": "JWT_SECRET",
            "approve_path": "/api/loan-application/999999/approve",
            "nonexistent_id": 999999,
        },
    },
}

_COREBANK = {
    "name": "corebank",
    "vhost": "corebank.midfield.lab",
    "login": {"path": "/api/login", "content_type": "json",
              "user_field": "username", "pass_field": "password"},
    "ssrf": {
        "path": "/api/fx-rate", "param": "provider_url",
        "internal_url": "https://10.10.30.20:9443/internal/admin/healthz",
        "control_url": "http://example.invalid/mf-ssrf-control",
        "expected_markers": ["corebank-admin"],
        "login_path": "/api/login", "login_json": True,
        "username": "dave", "password": "corebank-dave-2026",
    },
    "proof": {
        "ssrf_admin_read": {
            "internal_url": "https://10.10.30.20:9443/internal/admin/transactions",
            "control_url": "http://example.invalid/mf-ssrf-control",
            "expected_markers": ["T-1001", "T-1007"],
            "max_rows": 3,
        },
    },
}

_PROFILES: dict[str, dict[str, Any]] = {
    "10.10.10.10": _QUICKPAY,
    "10.10.20.10": _NEOLEND,
    "10.10.20.20": _COREBANK,
    "quickpay.midfield.lab": _QUICKPAY,
    "neolend.midfield.lab": _NEOLEND,
    "corebank.midfield.lab": _COREBANK,
}


def profile_for(host: str, port: int | None = None, vhost: str = "",
                mode: str = "midfield") -> dict[str, Any]:
    """Return the documented lab profile for an exact lab host/vhost.

    ``mode`` is kept for call-site compatibility; proof exploitation and
    consent are still enforced separately by the stage/API gates.
    """
    keys = [str(host or "").split(":", 1)[0].strip().lower(),
            str(vhost or "").split(":", 1)[0].strip().lower()]
    for key in keys:
        if key in _PROFILES:
            return deepcopy(_PROFILES[key])
    return {}
