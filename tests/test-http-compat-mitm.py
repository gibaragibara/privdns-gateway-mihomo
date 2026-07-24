#!/usr/bin/env python3
"""Regression tests for the narrow shared-MITM HTTP/2 compatibility shim."""
import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ADDON = ROOT / "deploy/mitm/http_compat_mitm.py"
UNIT = ROOT / "deploy/wloc/pdg-wloc.service"

spec = importlib.util.spec_from_file_location("http_compat_mitm", ADDON)
compat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compat)


class HeaderTuple(tuple):
    def __new__(cls, name, value):
        return super().__new__(cls, (name, value))


headers = [
    HeaderTuple(b":method", b"POST"),
    HeaderTuple(b"user-agent", b" mobile12306 "),
    (b"x-tab", b"\tvalue\t"),
    (b"x-empty", b" \t"),
    (b"x-internal", b"keep internal\tspace"),
]
normalized = list(compat.normalize_h2_value_ows(headers, None))
assert normalized[0] == headers[0]
assert normalized[1] == (b"user-agent", b"mobile12306")
assert type(normalized[1]) is HeaderTuple
assert normalized[2] == (b"x-tab", b"value")
assert normalized[3] == (b"x-empty", b"")
assert normalized[4] == headers[4]


def must_reject(header):
    try:
        list(compat.normalize_h2_value_ows([header], None))
    except compat.ProtocolError:
        return
    raise AssertionError(f"unsafe header was accepted: {header!r}")


must_reject((b" bad-name", b"value"))
must_reject((b"x-cr", b"\rvalue"))
must_reject((b"x-lf", b"value\n"))
must_reject((b"x-vt", b"\vvalue"))

unit = UNIT.read_text(encoding="utf-8")
assert "ConditionPathExists=/opt/pdg-bot/http_compat_mitm.py" in unit
compat_pos = unit.index("--scripts /opt/pdg-bot/http_compat_mitm.py")
wloc_pos = unit.index("--scripts /opt/pdg-bot/wloc_mitm.py")
adblock_pos = unit.index("--scripts /opt/pdg-bot/adblock_mitm.py")
assert compat_pos < wloc_pos < adblock_pos
assert "validate_inbound_headers=false" not in unit

for installer in (ROOT / "install.sh", ROOT / "deploy/bot/pdg.sh"):
    assert "deploy/mitm/http_compat_mitm.py" in installer.read_text(encoding="utf-8")

print("HTTP/2 MITM compatibility regression OK")
