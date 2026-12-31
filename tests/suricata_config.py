"""Shared suricata.yaml for the fixture validator and the benign checker.

One place sets the stock values a replay must match, so a quiet result means the
engine looked at the traffic:
  - the standard address groups, including $HTTP_SERVERS
  - libhtp request and response body limits at the stock 100 KiB (the built-in
    default is 4 KiB, which silently truncates body inspection)
  - eve events for the protocols the validator uses to prove a case was parsed
"""

ADDRESS_GROUPS = """\
    HOME_NET: "[10.0.0.0/8]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
"""

EVE_TYPES = ("alert", "http", "dns", "tls", "ftp", "anomaly")


def _ports(ports):
    return "[" + ", ".join(str(p) for p in ports) + "]"


def render(http_ports, ftp_ports=None):
    """Return the suricata.yaml text for the given HTTP (and optional FTP) ports."""
    ftp = ""
    if ftp_ports:
        ftp = f"    ftp:\n      enabled: yes\n      ports: {_ports(ftp_ports)}\n"
    ftp_group = f"    FTP_PORTS: \"{_ports(ftp_ports)}\"\n" if ftp_ports else ""
    # http and tls are logged in extended form: the validator's `parsed` checks read those fields.
    types = "".join(
        f"        - {t}:\n            extended: yes\n" if t in ("http", "tls") else f"        - {t}\n"
        for t in EVE_TYPES
    )
    return f"""\
%YAML 1.1
---
vars:
  address-groups:
{ADDRESS_GROUPS}  port-groups:
    HTTP_PORTS: "{_ports(http_ports)}"
{ftp_group}
app-layer:
  protocols:
    http:
      enabled: yes
      ports: {_ports(http_ports)}
      libhtp:
        default-config:
          request-body-limit: 100kb
          response-body-limit: 100kb
{ftp}    dns:
      tcp:
        enabled: yes
        detection-ports:
          dp: 53
    tls:
      enabled: yes
      detection-ports:
        dp: [443, 50031]

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
{types}
logging:
  default-log-level: error
  outputs:
    - console:
        enabled: yes
"""
