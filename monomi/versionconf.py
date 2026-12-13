"""
How far a server's CVE matches can be trusted (v1.36.0): its version_confidence.

Shodan matches CVEs to the version a server shows. Linux distributions
backport security fixes without changing that version: RHEL 8's Apache says
2.4.37 for years while carrying every later fix. So a CVE matched to a
distro build's version is usually already fixed. On Corporate Tools, one RHEL 8
server showed 226 banner CVEs, all of them backport false positives.

Each server with CVEs gets one of:

  confirmed      a versioned product, and nothing marks a distro build: the
                 version likely means what it says
  distro_build   an OS or header marker for a distribution that backports
                 (RHEL, CentOS, Rocky, Alma, Oracle, Amazon Linux, Debian,
                 Ubuntu, SUSE): the version alone can't say whether a CVE is
                 fixed. From outside it can't be checked either: Shodan's CPEs
                 and HTTP headers never carry the package revision (3ubuntu0.10)
  unverifiable   no versioned product at all: nothing to match a CVE against

with "why" (the CPE or header that decided it) and "distro" (its name, or
None). It's a label for KAIDOKU's ranking: MONOMI never drops or hides a CVE
because of it. Read from data MONOMI already has, so nothing is sent.

CVEs in InternetDB belong to the whole IP, not to one product, so the label
is per server.

Frozen versions (v1.36.1): Shodan often names no OS at all. From a bug bounty
run: openssl 1.1.1k, Apache 2.4.37, mod_wsgi 4.6.4 and Python 3.6, with 226
CVEs, and no OS CPE. Those are exactly the versions RHEL 8 ships and keeps
for its whole life. So when two or more of a server's versions match what
one distro release ships (FROZEN), it's distro_build too, "likely", with the
matches as the reason. Two, never one: a lone upstream Apache 2.4.37 is rare
but possible, and one match proves nothing.
"""

import re

CONFIRMED, DISTRO, UNVERIFIABLE = "confirmed", "distro_build", "unverifiable"

# OS CPEs (vendor, product) of distributions that backport fixes, and their names
DISTRO_CPES = {
    ("redhat", "enterprise_linux"): "Red Hat Enterprise Linux", ("redhat", "linux"): "Red Hat Linux",
    ("centos", "centos"): "CentOS", ("rockylinux", "rocky_linux"): "Rocky Linux",
    ("rocky", "rocky_linux"): "Rocky Linux", ("almalinux", "almalinux"): "AlmaLinux",
    ("oracle", "linux"): "Oracle Linux", ("amazon", "linux"): "Amazon Linux",
    ("amazon", "linux_2"): "Amazon Linux 2", ("amazon", "linux_2023"): "Amazon Linux 2023",
    ("debian", "debian_linux"): "Debian", ("canonical", "ubuntu_linux"): "Ubuntu",
    ("suse", "linux_enterprise_server"): "SUSE Linux Enterprise", ("suse", "suse_linux"): "SUSE Linux",
    ("opensuse", "leap"): "openSUSE Leap",
}
# The same in a Server / X-Powered-By header: "Apache/2.4.37 (Red Hat Enterprise Linux)",
# "nginx/1.18.0 (Ubuntu)", "PHP/7.2.24-0ubuntu0.18.04.17", "OpenSSL/1.1.1k-fips ... el8"
DISTRO_WORDS = [
    (re.compile(r"red\s?hat|\brhel\b|\.el[6-9]\b|\bel[6-9]_\d", re.I), "Red Hat Enterprise Linux"),
    (re.compile(r"\bcentos\b", re.I), "CentOS"),
    (re.compile(r"\brocky\b", re.I), "Rocky Linux"),
    (re.compile(r"\balmalinux\b", re.I), "AlmaLinux"),
    (re.compile(r"\boracle linux\b|\.0\.1\.el[6-9]", re.I), "Oracle Linux"),
    (re.compile(r"\bamazon\b|\.amzn[12]\b", re.I), "Amazon Linux"),
    (re.compile(r"\bubuntu\b|\dubuntu\d", re.I), "Ubuntu"),
    (re.compile(r"\bdebian\b|[+~]deb\d+u\d+|-\d+\+deb\d+", re.I), "Debian"),
    (re.compile(r"\bsuse\b", re.I), "SUSE"),
]


# (vendor, product, version) a distro release ships and keeps (backporting fixes
# into it), -> that release. Versions only distros still run years later; two or
# more matches from one release mark a server as that distro's build.
RHEL7 = "Red Hat Enterprise Linux 7 (or CentOS 7, Oracle 7, Amazon Linux 2)"
RHEL8 = "Red Hat Enterprise Linux 8 (or a rebuild: CentOS 8, Rocky 8, Alma 8, Oracle 8)"
RHEL9 = "Red Hat Enterprise Linux 9 (or a rebuild: Rocky 9, Alma 9, Oracle 9)"
FROZEN = {
    ("apache", "http_server", "2.4.6"): RHEL7, ("openbsd", "openssh", "7.4"): RHEL7,
    ("openssl", "openssl", "1.0.2k"): RHEL7, ("php", "php", "5.4.16"): RHEL7,
    ("python", "python", "2.7.5"): RHEL7,
    ("apache", "http_server", "2.4.37"): RHEL8, ("openbsd", "openssh", "8.0"): RHEL8,
    ("openssl", "openssl", "1.1.1k"): RHEL8, ("openssl", "openssl", "1.1.1g"): RHEL8,
    ("openssl", "openssl", "1.1.1c"): RHEL8, ("modwsgi", "mod_wsgi", "4.6.4"): RHEL8,
    ("python", "python", "3.6"): RHEL8, ("python", "python", "3.6.8"): RHEL8,
    ("nginx", "nginx", "1.14.1"): RHEL8,
    ("openbsd", "openssh", "8.7"): RHEL9, ("python", "python", "3.9"): RHEL9,
}
MIN_FROZEN = 2


def _frozen(cpes) -> tuple:
    """(release, [matching cpes]) for the release with the most frozen-version
    matches among the server's CPEs, or (None, [])."""
    hits = {}
    for cpe in cpes or []:
        parts = _cpe_parts(cpe)
        if not _versioned(parts):
            continue
        version = re.sub(r"p\d+$", "", parts[3])         # OpenSSH 8.0p1 -> 8.0
        release = FROZEN.get((parts[1], parts[2], version)) or FROZEN.get((parts[1], parts[2], parts[3]))
        if release:
            hits.setdefault(release, []).append(cpe)
    if not hits:
        return None, []
    release = max(hits, key=lambda r: len(hits[r]))
    return release, hits[release]


def _cpe_parts(cpe: str) -> list:
    """['a', 'apache', 'http_server', '2.4.37'] from cpe:/a:apache:http_server:2.4.37
    (the older URI form InternetDB uses) or cpe:2.3:a:apache:http_server:2.4.37:..."""
    text = cpe.strip().lower()
    if text.startswith("cpe:2.3:"):
        return text[len("cpe:2.3:"):].split(":")
    if text.startswith("cpe:/"):
        return text[len("cpe:/"):].split(":")
    return []


def _versioned(parts: list) -> bool:
    """A product CPE with a real version (not empty, '*' or '-')."""
    return len(parts) >= 4 and parts[0] == "a" and parts[3] not in ("", "*", "-")


def classify(cpes, headers=()) -> dict:
    """{"level", "why", "distro"} for one server, from its CPEs and, when a
    fingerprint ran, the header values that name its software."""
    for cpe in cpes or []:
        parts = _cpe_parts(cpe)
        if len(parts) >= 3 and parts[0] == "o" and (parts[1], parts[2]) in DISTRO_CPES:
            name = DISTRO_CPES[(parts[1], parts[2])]
            return {"level": DISTRO, "why": f"Shodan sees {name} ({cpe}), which backports fixes "
                    "without changing versions", "distro": name}
    for value in headers or []:
        for pattern, name in DISTRO_WORDS:
            if pattern.search(str(value)):
                return {"level": DISTRO, "why": f"the header \"{str(value)[:80]}\" names {name}, which "
                        "backports fixes without changing versions", "distro": name}
    release, matched = _frozen(cpes)
    if len(matched) >= MIN_FROZEN:
        names = ", ".join(" ".join(_cpe_parts(c)[2:4]) for c in matched)
        return {"level": DISTRO, "why": f"its versions are the ones {release.split(' (')[0]} ships and keeps "
                f"({names}), so it's likely that distro's build, which backports fixes", "distro": release}
    versioned = [c for c in cpes or [] if _versioned(_cpe_parts(c))]
    if versioned:
        return {"level": CONFIRMED, "why": f"a versioned product ({versioned[0]}) and no distro build marker",
                "distro": None}
    return {"level": UNVERIFIABLE, "why": "no versioned product in Shodan's data, so nothing to match "
            "a CVE against", "distro": None}


def refine(results: dict) -> int:
    """After --fingerprint (v1.36.0): a server whose CPEs named no distro, but
    whose hosts' headers do ("Apache/2.4.37 (Red Hat Enterprise Linux)"),
    becomes distro_build. Returns how many servers changed. A label that is
    already distro_build is never weakened."""
    ips = (results.get("exposure") or {}).get("ips") or {}
    hosts = (results.get("fingerprint") or {}).get("hosts") or {}
    changed = 0
    for d in ips.values():
        if not d.get("vulns") or (d.get("version_confidence") or {}).get("level") == DISTRO:
            continue
        values = [v for h in d.get("hosts") or [] for k, v in ((hosts.get(h) or {}).get("headers") or {}).items()
                  if k.lower() in ("server", "x-powered-by")]
        if not values:
            continue
        label = classify(d.get("cpes") or [], values)
        if label["level"] == DISTRO:
            d["version_confidence"] = label
            changed += 1
    return changed


# Software that doesn't fit the host (v1.36.2). From a bug bounty run: an IP
# whose only name is core-kafka-broker-payments-0 showed Odoo, Django and
# PyGreSQL in Shodan's data, a Python web app on a Kafka broker. Cloud
# addresses get reused and InternetDB never says when it last saw an IP, so
# the likeliest answer is an old record of whoever had the address before.
# The CVEs then aren't this server's at all. Only flagged when every host on
# the IP is named for one of these jobs (a mixed server could run anything),
# and only for web app software, which none of these jobs needs.
HOST_ROLES = [
    ({"kafka", "broker", "zookeeper", "rabbitmq", "amqp", "mqtt", "nats"}, "message broker"),
    ({"mail", "mta", "smtp", "mx", "imap", "pop", "pop3", "postfix", "exim"}, "mail server"),
    ({"vpn", "openvpn", "wireguard", "ipsec"}, "VPN"),
    ({"pbx", "sip", "voip", "asterisk", "freeswitch"}, "phone system"),
    ({"ns", "dns", "resolver", "bind"}, "DNS server"),
    ({"redis", "memcached", "mongo", "mongodb", "mysql", "postgres", "postgresql", "db",
      "elasticsearch", "cassandra"}, "database"),
]
WEB_APPS = {
    "odoo": "Odoo", "django": "Django", "flask": "Flask", "wordpress": "WordPress",
    "drupal": "Drupal", "joomla": "Joomla", "joomla!": "Joomla", "magento": "Magento",
    "laravel": "Laravel", "ruby_on_rails": "Rails", "rails": "Rails", "strapi": "Strapi",
    "ghost": "Ghost", "mediawiki": "MediaWiki", "phpmyadmin": "phpMyAdmin", "moodle": "Moodle",
    "nextcloud_server": "Nextcloud", "owncloud": "ownCloud", "prestashop": "PrestaShop",
}


def _role(host: str):
    """The job a host's name says it does, or None. Words are split on dots
    and dashes, with trailing digits dropped (mta1, ns2, broker-0)."""
    words = {re.sub(r"\d+$", "", w) for w in re.split(r"[.\-_]", host.lower())}
    for names, role in HOST_ROLES:
        if words & names:
            return role
    return None


def host_fit(hosts, cpes):
    """None when the software fits, else {"role", "software", "why"} (v1.36.2)."""
    hosts = list(hosts or [])
    roles = {_role(h) for h in hosts}
    if not hosts or None in roles or len(roles) != 1:
        return None
    software = sorted({WEB_APPS[p[2]] for p in map(_cpe_parts, cpes or [])
                       if len(p) >= 3 and p[0] == "a" and p[2] in WEB_APPS})
    if not software:
        return None
    role = roles.pop()
    named = ", ".join(hosts[:2]) + (f" and {len(hosts) - 2} more" if len(hosts) > 2 else "")
    return {"role": role, "software": software,
            "why": (f"named like a {role} ({named}), but Shodan shows web app software "
                    f"({', '.join(software)}): its record for this IP may be old (cloud addresses "
                    "get reused), so its CVEs may not be this server's. --fingerprint checks what "
                    "answers now")}
