"""
Local-only guard.

The studio listens on localhost, but any website open in the same browser can
still send it requests. This guard blocks DNS rebinding and cross-site writes.
For GitHub Codespaces, the forwarded app.github.dev hostname is allowed; keep
the forwarded port PRIVATE so GitHub authentication remains in front of it.
"""
from flask import jsonify, request

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}
_CODESPACES_SUFFIX = ".app.github.dev"

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _hostname(netloc: str) -> str:
    """'localhost:7070' → 'localhost', '[::1]:7070' → '[::1]'."""
    netloc = (netloc or "").strip().lower()
    if netloc.startswith("["):
        return netloc.split("]", 1)[0] + "]"
    return netloc.rsplit(":", 1)[0] if netloc.count(":") == 1 else netloc


def _allowed_host(host: str) -> bool:
    """Allow loopback or a genuine GitHub Codespaces forwarded hostname."""
    hostname = _hostname(host)
    return hostname in _LOCAL_HOSTS or (
        hostname.endswith(_CODESPACES_SUFFIX)
        and bool(hostname[:-len(_CODESPACES_SUFFIX)])
        and "." not in hostname[:-len(_CODESPACES_SUFFIX)]
    )


def _same_origin(url: str) -> bool:
    """True when url (an Origin or Referer) is this studio itself."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    return parts.scheme in ("http", "https") and parts.netloc.lower() == request.host.lower()


def local_only():
    # DNS rebinding: only loopback and the exact GitHub Codespaces domain are trusted.
    if not _allowed_host(request.host):
        return jsonify({"ok": False, "error": "YAAS only accepts requests to localhost or its private Codespaces URL."}), 403

    if request.method not in _WRITE_METHODS:
        return None
    # Browsers attach Origin to cross-site writes (Referer as a fallback).
    origin = request.headers.get("Origin")
    if origin is not None:
        if not _same_origin(origin):          # includes the opaque "null" origin
            return jsonify({"ok": False, "error": "Cross-site request blocked."}), 403
    else:
        referer = request.headers.get("Referer")
        if referer and not _same_origin(referer):
            return jsonify({"ok": False, "error": "Cross-site request blocked."}), 403
    # A JSON body forces a CORS preflight, which a foreign page can't pass.
    if request.method in ("POST", "PUT", "PATCH") and not request.is_json:
        return jsonify({"ok": False, "error": "Send requests as JSON."}), 415
    return None


def init_app(app):
    app.before_request(local_only)
