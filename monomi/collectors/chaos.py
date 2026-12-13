"""
ProjectDiscovery Chaos collector (chaos.projectdiscovery.io), v1.37.0.

Chaos is ProjectDiscovery's DNS dataset: subdomains it collects all the time
from many passive sources, with curated data for public bug bounty programs.
One request per scan, to their API, never to the target: 100% passive.

It needs a key: free, from cloud.projectdiscovery.io, in PDCP_API_KEY (the
name ProjectDiscovery's own tools use). Without one the source doesn't run at
all, and that's not a failure: nothing to report, no "Not complete", no gap
in history. The API allows 60 requests a minute per IP.

The answer lists name prefixes, not full names:
{"domain": "uber.com", "subdomains": ["*", "*.cfe", "1.dev", ...], "count": 9948}
so each one gets the domain added ("1.dev" -> 1.dev.uber.com). "*" is a
wildcard on the domain itself, "*.cfe" one on cfe.uber.com: subdomains_in()
turns wildcards into the name they cover, like a certificate's.
"""

import os

import requests

from monomi.collectors.pacing import CHAOS as PACER
from monomi.common import USER_AGENT, now_utc, subdomains_in

API_URL = "https://dns.projectdiscovery.io/dns/{domain}/subdomains"
KEY_VAR = "PDCP_API_KEY"
LABEL = "Chaos"
TIMEOUT = 60            # big programs answer with tens of thousands of names
MAX_WAIT = 5


def api_key() -> str | None:
    """The key from the environment, or None (the source doesn't run)."""
    key = os.environ.get(KEY_VAR, "").strip()
    return key or None


def full_names(prefixes, domain: str) -> list[str]:
    """Chaos's prefixes as hostnames: "1.dev" -> 1.dev.<domain>, "*" -> *.<domain>.
    A name that already ends in the domain is kept as it is."""
    domain = domain.lower().strip(".")
    out = []
    for p in prefixes:
        if not isinstance(p, str):
            continue
        p = p.strip().strip(".").lower()
        if not p:
            out.append(domain)
        elif p == domain or p.endswith("." + domain):
            out.append(p)
        else:
            out.append(f"{p}.{domain}")
    return out


def fetch_raw(domain: str, timeout: int = TIMEOUT) -> list[str]:
    """The name prefixes Chaos knows for the domain. [] when it knows none."""
    key = api_key()
    if not key:
        raise RuntimeError(f"{LABEL} needs a key in {KEY_VAR} (free at cloud.projectdiscovery.io)")
    PACER.acquire(max_wait=MAX_WAIT)
    try:
        resp = requests.get(API_URL.format(domain=domain),
                            headers={"User-Agent": USER_AGENT, "Authorization": key}, timeout=timeout)
    except requests.RequestException as e:
        raise RuntimeError(f"{LABEL} request failed: {e}")
    if resp.status_code == 404:
        return []            # not in the dataset
    if resp.status_code in (401, 403):
        raise RuntimeError(f"{LABEL} refused the key in {KEY_VAR} (HTTP {resp.status_code})")
    if resp.status_code == 429:
        PACER.cool_down(60)
        raise RuntimeError(f"{LABEL} rate limit hit. Try again later.")
    if resp.status_code != 200:
        raise RuntimeError(f"{LABEL} returned HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError:
        raise RuntimeError(f"{LABEL} returned invalid JSON")
    names = body.get("subdomains") if isinstance(body, dict) else None
    if names is None and isinstance(body, dict) and body.get("count") == 0:
        return []
    if not isinstance(names, list):
        raise RuntimeError(f"{LABEL} answered without a list of subdomains")
    return [n for n in names if isinstance(n, str)]


def collect(domain: str) -> dict:
    prefixes = fetch_raw(domain)
    subdomains = subdomains_in(full_names(prefixes, domain), domain)
    return {
        "source": "chaos",
        "collected_at": now_utc(),
        "domain": domain,
        "names_seen": len(prefixes),
        "subdomain_count": len(subdomains),
        "subdomains": subdomains,
    }
