#!/usr/bin/env python3
"""Read-only audit of approved subnet routes (Linear TIN-5125).

Tailscale auto-approvers match a key and every smaller prefix inside it, and
the policy language has no exact-match form. So a router that holds
tag:subnet-router could still get a voter /32 inside 192.168.70.0/24
approved. On 2026-12-07 such a /32 sent honey's etcd peer traffic into
tailscale0 and etcd lost its leader (TIN-5125 ef553466). This audit reads
every device's approved routes and fails when one of them is:

- a host route (/32 or /128);
- inside 192.168.70.0/24 and not the /24 itself on a listed router;
- not listed in config/approved-routes.json for that hostname.

Exit routes (0.0.0.0/0, ::/0) pass only on a device tagged tag:exit-node.
The audit never writes. It needs only the devices:core:read scope.
"""

import argparse
import ipaddress
import json
from pathlib import Path
import sys
import urllib.parse
import urllib.request

from policy_api import API_BASE, parse_object, request_bytes
from policy_source import PolicyError, ROOT, strict_json_loads

ALLOWLIST = ROOT / "config/approved-routes.json"
OAUTH_TOKEN_URL = "https://api.tailscale.com/api/v2/oauth/token"
EXIT_ROUTES = {"0.0.0.0/0", "::/0"}
EXIT_TAG = "tag:exit-node"


def load_allowlist(path=ALLOWLIST):
    try:
        value = strict_json_loads(Path(path).read_bytes())
        routes = value["routes"]
        voter_lan = ipaddress.ip_network(value["voter_lan"])
        if value["schema_version"] != 1 or not isinstance(routes, dict):
            raise ValueError()
        allowed = {}
        for host, prefixes in routes.items():
            if not isinstance(host, str) or not isinstance(prefixes, list):
                raise ValueError()
            allowed[host] = {str(ipaddress.ip_network(p)) for p in prefixes}
        return allowed, voter_lan
    except (OSError, KeyError, TypeError, ValueError, PolicyError):
        raise PolicyError("approved route list is invalid") from None


def audit(devices, allowed, voter_lan):
    """Return a list of findings. Each finding names a host, a prefix and a rule."""
    findings = []
    holders = {}
    for device in devices:
        host = device.get("hostname", "")
        tags = device.get("tags") or []
        enabled = device.get("enabledRoutes") or []
        if enabled:
            holders[host] = holders.get(host, 0) + 1
        for raw in enabled:
            net = ipaddress.ip_network(raw, strict=False)
            prefix = str(net)
            if prefix in EXIT_ROUTES:
                if EXIT_TAG not in tags:
                    findings.append({"host": host, "prefix": prefix, "rule": "exit route without tag:exit-node"})
                continue
            if net.prefixlen == net.max_prefixlen:
                findings.append({"host": host, "prefix": prefix, "rule": "host route approved"})
            if net.version == voter_lan.version and net.overlaps(voter_lan):
                if not (net == voter_lan and voter_lan.compressed in allowed.get(host, set())):
                    findings.append({"host": host, "prefix": prefix, "rule": "route inside the voter LAN"})
            if prefix not in allowed.get(host, set()):
                findings.append({"host": host, "prefix": prefix, "rule": "route not in approved-routes.json"})
    for host, count in sorted(holders.items()):
        if count > 1:
            findings.append({"host": host, "prefix": "", "rule": "hostname holds routes on more than one device"})
    return findings


def fetch_devices(bearer):
    request = urllib.request.Request(API_BASE + "/devices?fields=all",
                                     headers={"Authorization": "Bearer " + bearer, "Accept": "application/json"})
    status, body, _etag = request_bytes(request)
    if status != 200:
        raise PolicyError(f"device read failed (HTTP {status})")
    devices = parse_object(body).get("devices")
    if not isinstance(devices, list) or not devices:
        raise PolicyError("device response has no devices")
    return devices


def oauth_read_token(stream):
    """Exchange an OAuth pair, read as JSON on stdin, for a devices:core:read token."""
    try:
        pair = json.loads(stream.read(8192))
        client_id, secret = pair["client_id"], pair["client_secret"]
        if not isinstance(client_id, str) or not isinstance(secret, str) or not client_id or not secret:
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        raise PolicyError("stdin must hold a JSON object with client_id and client_secret") from None
    data = urllib.parse.urlencode({"client_id": client_id, "client_secret": secret,
                                   "grant_type": "client_credentials", "scope": "devices:core:read"}).encode()
    request = urllib.request.Request(OAUTH_TOKEN_URL, data=data,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    status, body, _etag = request_bytes(request)
    if status != 200:
        raise PolicyError(f"OAuth exchange failed (HTTP {status})")
    token = parse_object(body).get("access_token")
    if not isinstance(token, str) or not token:
        raise PolicyError("OAuth response has no access token")
    return token


def run(bearer, out=sys.stdout):
    allowed, voter_lan = load_allowlist()
    devices = fetch_devices(bearer)
    findings = audit(devices, allowed, voter_lan)
    approved = sorted({(d.get("hostname", ""), r) for d in devices for r in (d.get("enabledRoutes") or [])})
    print(json.dumps({"devices": len(devices), "approved_routes": [f"{h} {r}" for h, r in approved],
                      "findings": findings}, sort_keys=True), file=out)
    if findings:
        raise PolicyError(f"route audit found {len(findings)} problem(s)")
    print("Route audit passed: every approved route is listed and none is a host or voter-LAN sub-prefix.", file=out)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--oauth-stdin", action="store_true", required=True,
                        help="read {client_id, client_secret} JSON on stdin; request devices:core:read only")
    parser.parse_args()
    try:
        run(oauth_read_token(sys.stdin))
        return 0
    except PolicyError as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
