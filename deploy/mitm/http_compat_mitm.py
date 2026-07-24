#!/usr/bin/env python3
"""Narrow HTTP/2 compatibility shim for the shared MITM sidecar.

Some iOS apps send HTTP/2 field values with optional whitespace at the
boundary. hyper-h2 rejects the entire stream before mitmproxy addon hooks run.
We normalize only SP/HTAB around values and leave every other h2 validation in
place, including header names, pseudo headers, authority/path, TE, and
connection-specific fields.
"""
from __future__ import annotations

import logging
from string import whitespace

try:
    from h2 import utilities as H2_UTILITIES
    from h2.exceptions import ProtocolError
except ImportError:  # Unit tests can exercise the pure normalizer without h2.
    H2_UTILITIES = None

    class ProtocolError(Exception):
        pass

try:
    from mitmproxy import ctx as MITM_CTX
except ImportError:  # Unit tests do not require mitmproxy.
    MITM_CTX = None


LOG = logging.getLogger("pdg-http-compat")
WHITESPACE = frozenset(map(ord, whitespace))
_NORMALIZATION_LOG_LIMIT = 8
_normalization_logs = 0


def _boundary_whitespace(value):
    if not value:
        return False
    first, last = value[0], value[-1]
    if isinstance(first, str):
        first, last = ord(first), ord(last)
    return first in WHITESPACE or last in WHITESPACE


def _strip_value_ows(value):
    if isinstance(value, bytes):
        return value.strip(b" \t")
    if isinstance(value, str):
        return value.strip(" \t")
    return value


def _replace_value(header, value):
    if type(header) is tuple:
        return (header[0], value)
    try:
        return header.__class__(header[0], value)
    except TypeError:
        return (header[0], value)


def _log_normalized(name):
    global _normalization_logs
    if _normalization_logs >= _NORMALIZATION_LOG_LIMIT:
        return
    _normalization_logs += 1
    if isinstance(name, bytes):
        name = name.decode("ascii", "replace")
    message = "HTTP/2 compatibility normalized surrounding OWS header=%s" % name
    if MITM_CTX is not None:
        logger = getattr(MITM_CTX, "log", None)
        method = getattr(logger, "info", None)
        if callable(method):
            method(message)
            return
    LOG.info(message)


def normalize_h2_value_ows(headers, _validation_flags):
    """Yield h2 headers after removing only legal value-side OWS."""
    for header in headers:
        name, value = header[0], header[1]
        if not name:
            raise ProtocolError("Received header name with zero length.")
        if _boundary_whitespace(name):
            raise ProtocolError(
                "Received header name surrounded by whitespace %r" % name)
        if not value or not _boundary_whitespace(value):
            yield header
            continue

        cleaned = _strip_value_ows(value)
        # Only SP and HTAB are optional whitespace. CR/LF/VT/FF and other
        # boundary whitespace remain protocol errors instead of being hidden.
        if cleaned == value or (cleaned and _boundary_whitespace(cleaned)):
            raise ProtocolError(
                "Received header value surrounded by invalid whitespace %r" % value)
        yield _replace_value(header, cleaned)
        _log_normalized(name)


normalize_h2_value_ows._pdg_http_compat = True


def install_h2_compat():
    if H2_UTILITIES is None:
        raise RuntimeError("hyper-h2 is unavailable; HTTP compatibility cannot start")
    current = getattr(H2_UTILITIES, "_reject_surrounding_whitespace", None)
    if not callable(current):
        raise RuntimeError("unsupported hyper-h2: whitespace validator is missing")
    if getattr(current, "_pdg_http_compat", False):
        return
    H2_UTILITIES._reject_surrounding_whitespace = normalize_h2_value_ows


class HttpCompatAddon:
    def load(self, _loader):
        install_h2_compat()


if H2_UTILITIES is not None:
    install_h2_compat()


addons = [HttpCompatAddon()]
