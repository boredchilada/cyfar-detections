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
    """Return (alerts {sid: msg}, parsed protocol event types, TLS anomaly event names)."""
    alerts = {}
    protocols = set()
    anomalies = set()
    if not os.path.exists(eve_path):
        return alerts, protocols, anomalies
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
            elif kind == "anomaly":
                detail = event.get("anomaly", {})
                if (detail.get("app_proto") or event.get("app_proto")) == "tls":
                    anomalies.add(str(detail.get("event", "unknown")))
    return alerts, protocols, anomalies


def expected_protocols(request_spec, rule_text=None, override=None, reason=None):
    """Return the protocols a case must produce an app-layer event for.

    `override` is the case's `app_proto` field: a protocol name, a list of names,
    or "none" for a case that deliberately has no app-layer event; `reason` (the
    case's `app_proto_reason`) is required with it. Otherwise a
    non-raw request is HTTP, and a raw request takes the protocol named in the
    rule header (`alert tls ...`); a plain `tcp` rule on raw bytes needs none.
    With no rule text (the benign corpus runs every rule), a raw request takes the
    protocol of its port: 443 TLS, 53 DNS, 21 or 2121 FTP, 80, 8000, 8080 or 8888 HTTP.
    """
    if override is not None:
        if not (isinstance(reason, str) and reason.strip()):
            raise ValueError("app_proto needs a non-blank app_proto_reason: it changes what INVALID checks")
        names = [override] if isinstance(override, str) else list(override)
        return set() if names == ["none"] else set(names)
    raw_mode = any(
        key in request_spec for key in ("raw", "raw_segments", "raw_hex", "raw_hex_segments", "dialog_hex")
    )
    if not raw_mode:
        return {"http"}
    if rule_text is None:
        port = request_spec.get("port", 21)
        mapped = {443: "tls", 50031: "tls", 53: "dns", 21: "ftp", 2121: "ftp",
                  80: "http", 8000: "http", 8080: "http", 8888: "http"}.get(port)
        return {mapped} if mapped else set()
    return {p for p in _RULE_HEADER.findall(rule_text) if p in PARSED_PROTOCOLS}


def check_parsed(expected, seen):
    """Return an INVALID reason string, or None when the expected protocol was seen."""
    if not expected or expected & seen:
        return None
    return f"no {'/'.join(sorted(expected))} event in eve.json (saw {sorted(seen) or 'none'}): traffic was not parsed"


def check_anomalies(anomalies, allowed=(), reason=None):
    """Return an INVALID reason when TLS logged an app-layer anomaly the case did not declare.

    A ClientHello the parser accepted but flagged (a bad extension or SNI length)
    still carries the bytes the rule saw, so a quiet result on it is not evidence.
    A case declares an expected anomaly with `tls_anomalies: [event names]` and a
    non-blank `tls_anomalies_reason`.
    """
    if allowed and not (isinstance(reason, str) and reason.strip()):
        raise ValueError("tls_anomalies needs a non-blank tls_anomalies_reason")
    extra = set(anomalies) - set(allowed)
    if extra:
        return f"TLS anomaly {sorted(extra)}: the parser flagged the stream, so the result is not trusted"
    return None
