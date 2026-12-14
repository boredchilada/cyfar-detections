"""Read eve.json and decide whether a replay was parsed by the expected app-layer protocol.

A quiet result is only evidence when the engine parsed the traffic. A case whose
expected protocol never shows up in eve.json is INVALID, not PASS.
"""

import json
import os
import re

PARSED_PROTOCOLS = ("http", "dns", "tls", "ftp")

# Canary for TLS. A client hello with no server reply logs no `tls` event, and the
# flow's app_proto label is set from the first bytes, so it proves nothing: a
# ClientHello with a corrupted length keeps the label but is never parsed. This
# rule fires only when the TLS parser accepted the client hello. Its alert is
# removed from results and counts as a `tls` parse.
CANARY_SID = 1999000100
CANARY_RULE = (
    'alert tls any any -> any any (msg:"HARNESS canary TLS ClientHello parsed"; '
    f"flow:to_server; ssl_state:client_hello; sid:{CANARY_SID}; rev:1;)"
)
_RULE_HEADER = re.compile(r"^\s*(?:alert|drop|reject|pass)\s+(\w+)\s", re.M)


def read_eve(eve_path):
    """Return (alert SIDs with messages as {sid: msg}, set of parsed protocol event types)."""
    alerts = {}
    protocols = set()
    if not os.path.exists(eve_path):
        return alerts, protocols
    with open(eve_path) as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = event.get("event_type")
            if kind == "alert":
                sid = event.get("alert", {}).get("signature_id")
                if sid is not None and int(sid) == CANARY_SID:
                    protocols.add("tls")
                elif sid is not None:
                    alerts[int(sid)] = event.get("alert", {}).get("signature", "")
            elif kind in PARSED_PROTOCOLS:
                protocols.add(kind)
    return alerts, protocols
    with open(eve_path) as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = event.get("event_type")
            if kind == "alert":
                sid = event.get("alert", {}).get("signature_id")
                if sid is not None and int(sid) == CANARY_SID:
                    protocols.add("tls")
                elif sid is not None:
                    alerts[int(sid)] = event.get("alert", {}).get("signature", "")
            elif kind in PARSED_PROTOCOLS:
                protocols.add(kind)
            elif kind == "flow":
                # A TLS client hello or DNS query with no server reply is detected
                # (the flow gets its app_proto) but logs no tls or dns event. HTTP
                # needs a real http event: a flow labelled http can still have an
                # unparsed request, which is the case INVALID exists to catch.
                proto = event.get("app_proto")
                if proto in PARSED_PROTOCOLS and proto != "http":
                    protocols.add(proto)
    return alerts, protocols


def expected_protocols(request_spec, rule_text=None, override=None, reason=None):
    """Return the protocols a case must produce an app-layer event for.

    `override` is the case's `app_proto` field: a protocol name, a list of names,
    or "none" for a case that deliberately has no app-layer event; `reason` (the
    case's `app_proto_reason`) is required with it. Otherwise a
    non-raw request is HTTP, and a raw request takes the protocol named in the
    rule header (`alert tls ...`); a plain `tcp` rule on raw bytes needs none.
    With no rule text (the benign corpus runs every rule), a raw request takes the
    protocol of its port: 443 TLS, 53 DNS, 21 or 2121 FTP.
    """
    if override is not None:
        if not reason:
            raise ValueError("app_proto needs an app_proto_reason: it changes what INVALID checks")
        names = [override] if isinstance(override, str) else list(override)
        return set() if names == ["none"] else set(names)
    raw_mode = any(
        key in request_spec for key in ("raw", "raw_segments", "raw_hex", "raw_hex_segments")
    )
    if not raw_mode:
        return {"http"}
    if rule_text is None:
        port = request_spec.get("port", 21)
        mapped = {443: "tls", 50031: "tls", 53: "dns", 21: "ftp", 2121: "ftp"}.get(port)
        return {mapped} if mapped else set()
    return {p for p in _RULE_HEADER.findall(rule_text) if p in PARSED_PROTOCOLS}


def check_parsed(expected, seen):
    """Return an INVALID reason string, or None when the expected protocol was seen."""
    if not expected or expected & seen:
        return None
    return f"no {'/'.join(sorted(expected))} event in eve.json (saw {sorted(seen) or 'none'}): traffic was not parsed"
