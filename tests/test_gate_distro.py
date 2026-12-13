"""v1.36.2: two follow-ups from the Corporate Tools run.

1. A server whose CVE matches all come from a distro build (RHEL 8's frozen
   versions, which backport fixes) is no longer an attack path: its CVEs
   aren't an observed way in, so the path becomes a lead that says why.
2. Software that doesn't fit the host: an IP named only like a Kafka broker
   showed Odoo and Django in Shodan's data. The record is likely old (cloud
   addresses get reused), so MONOMI says so instead of trusting its CVEs.
"""

from monomi import cli, internetdb, versionconf
from test_paths import lab_results, other_leads, run, three_side_doors, with_cves

RHEL8 = ["cpe:/a:apache:http_server:2.4.37", "cpe:/a:openssl:openssl:1.1.1k",
         "cpe:/a:modwsgi:mod_wsgi:4.6.4", "cpe:/a:python:python:3.6"]
UPSTREAM = ["cpe:/a:apache:http_server:2.4.62"]


def label(results, cpes, ip="198.51.100.7"):
    d = results["exposure"]["ips"][ip]
    d["cpes"] = cpes
    d["version_confidence"] = versionconf.classify(cpes)
    return results


def no_side_door():
    results = lab_results()
    results["enrichment"]["hosts"].pop("staging")
    results["subdomains"].remove("staging")
    results["email"]["verdict"]["verdict"] = "protected"
    return results


# --- 1. the gate --------------------------------------------------------------

def test_a_distro_builds_cves_are_a_lead_not_a_path():
    out, ev = run(label(with_cves(no_side_door()), RHEL8))
    assert out["paths"] == [] and out["fix_first"] is None
    (lead,) = other_leads(out)
    assert lead["title"] == ("Check whether the CVEs matched to 198.51.100.7 apply "
                             "(Red Hat Enterprise Linux 8 build)")
    assert lead["severity"] == "Low"
    assert lead["missing"] == ("198.51.100.7 is a Red Hat Enterprise Linux 8 build: its 1 CVE match(es) "
                               "come from versions that backport fixes, so none is shown to apply "
                               "(version_confidence)")
    assert set(lead["targets"]) == {"hosts", "ips", "cves", "versions"}   # the contract's keys, unchanged
    assert lead["targets"]["cves"] == ["CVE-2099-0001"]       # the CVEs are kept, only demoted


def test_without_the_check_it_would_be_a_path(monkeypatch):
    # AGENTS.md: a gate check needs a test that removes it and shows the change
    from monomi import gate
    monkeypatch.setattr(gate, "distro_ips", lambda results: {})
    out, ev = run(label(with_cves(no_side_door()), RHEL8))
    (path,) = out["paths"]
    assert path["title"].startswith("Check whether the CVEs matched to 198.51.100.7")


def test_a_confirmed_server_is_still_an_attack_path():
    out, ev = run(label(with_cves(no_side_door()), UPSTREAM))
    (path,) = out["paths"]
    assert path["title"] == "Exploit known flaws on 198.51.100.7"


def test_a_distro_builds_cves_dont_open_a_side_door():
    # Three test hosts on the server: with an upstream version that's a path,
    # with a distro build's matches it's only "check whether"
    out, ev = run(label(three_side_doors(), UPSTREAM))
    assert [p["title"] for p in out["paths"]][0].startswith("Use ")
    out, ev = run(label(three_side_doors(), RHEL8))
    assert not any("side door" in p["title"] for p in out["paths"])
    assert any(p["title"].startswith("Check whether") and "side door" in p["title"] for p in out["leads"])


# --- 2. software that doesn't fit the host -----------------------------------

ODOO = ["cpe:/a:odoo:odoo", "cpe:/a:djangoproject:django:3.1", "cpe:/a:pygresql:pygresql",
        "cpe:/a:python:python:3.8"]


def test_web_app_software_on_a_broker_is_flagged():
    fit = versionconf.host_fit(["core-kafka-broker-payments-0.corp.test"], ODOO)
    assert fit["role"] == "message broker"
    assert fit["software"] == ["Django", "Odoo"]           # by product name; PyGreSQL is a library
    assert "may be old" in fit["why"] and "--fingerprint" in fit["why"]


def test_one_web_app_is_enough():
    fit = versionconf.host_fit(["mta1.corp.test"], ["cpe:/a:djangoproject:django:3.1"])
    assert fit["role"] == "mail server" and fit["software"] == ["Django"]


def test_names_are_split_on_dashes_and_trailing_digits():
    assert versionconf._role("ns2.corp.test") == "DNS server"
    assert versionconf._role("core-kafka-broker-0.corp.test") == "message broker"
    assert versionconf._role("pbx3test.corp.test") is None            # one word, not "pbx"
    assert versionconf._role("dashboard.corp.test") is None           # "dash", not "db" or "ns"
    assert versionconf._role("mailchimp-sync.corp.test") is None      # "mailchimp" isn't "mail"


def test_nothing_flagged_when_it_fits_or_the_server_is_mixed():
    assert versionconf.host_fit(["kafka-0.corp.test"], ["cpe:/a:apache:kafka:3.6"]) is None
    assert versionconf.host_fit(["kafka-0.corp.test", "www.corp.test"], ODOO) is None   # mixed
    assert versionconf.host_fit(["www.corp.test"], ODOO) is None                         # no job in the name
    assert versionconf.host_fit([], ODOO) is None
    assert versionconf.host_fit(["kafka-0.corp.test", "mta1.corp.test"], ODOO) is None   # two jobs


def test_lookup_saves_the_mismatch_and_the_terminal_says_it(monkeypatch):
    monkeypatch.setattr(internetdb, "lookup_one", lambda ip: {"ports": [443], "vulns": ["CVE-2020-29396"],
                                                              "tags": [], "cpes": list(ODOO)})
    got = internetdb.lookup({"hosts": {"core-kafka-broker-payments-0.corp.test": {"ips": ["3.135.160.45"]}},
                             "ip_info": {"3.135.160.45": {"provider": "AWS"}}})
    d = got["ips"]["3.135.160.45"]
    assert d["host_mismatch"]["role"] == "message broker"
    assert got["unique_cves"] == ["CVE-2020-29396"]                    # a note only: nothing dropped
    (line,) = cli.mismatch_lines(list(got["ips"].items()))
    assert line.startswith("3.135.160.45: named like a message broker (core-kafka-broker-payments-0")


def test_a_server_without_cves_is_never_checked(monkeypatch):
    monkeypatch.setattr(internetdb, "lookup_one", lambda ip: {"ports": [443], "vulns": [], "tags": [],
                                                              "cpes": list(ODOO)})
    got = internetdb.lookup({"hosts": {"kafka-0.corp.test": {"ips": ["3.1.1.1"]}},
                             "ip_info": {"3.1.1.1": {"provider": "AWS"}}})
    assert "host_mismatch" not in got["ips"]["3.1.1.1"]


# --- v1.36.3: a stale record is a lead too; "an Ubuntu build" ----------------

def stale(results, ip="198.51.100.7"):
    d = results["exposure"]["ips"][ip]
    d["cpes"] = ["cpe:/a:palletsprojects:flask:2.0.1"]
    d["version_confidence"] = versionconf.classify(d["cpes"])
    d["host_mismatch"] = {"role": "message broker", "software": ["Flask"], "why": "named like a message broker"}
    return results


def test_cves_on_a_stale_record_are_a_lead_not_a_path():
    out, ev = run(stale(with_cves(no_side_door())))
    assert out["paths"] == []
    (lead,) = other_leads(out)
    assert lead["title"] == ("Check whether the CVEs matched to 198.51.100.7 are this server's "
                             "(Shodan's record looks old)")
    assert lead["missing"].startswith("198.51.100.7's CVEs rest on a Shodan record that looks old: it's named "
                                      "like a message broker but the record shows Flask")
    assert "--fingerprint" in lead["missing"]


def test_without_the_stale_check_it_would_be_a_path(monkeypatch):
    from monomi import gate
    monkeypatch.setattr(gate, "stale_ips", lambda results: {})
    out, ev = run(stale(with_cves(no_side_door())))
    assert len(out["paths"]) == 1


def test_a_stale_record_doesnt_open_a_side_door():
    out, ev = run(stale(three_side_doors()))
    assert not any("side door" in p["title"] for p in out["paths"])
    assert any(p["title"].startswith("Check whether") and "side door" in p["title"] for p in out["leads"])


def test_an_ubuntu_build():
    ubuntu = ["cpe:/a:nginx:nginx:1.18.0", "cpe:/o:canonical:ubuntu_linux:20.04"]
    out, ev = run(label(with_cves(no_side_door()), ubuntu))
    (lead,) = other_leads(out)
    assert lead["missing"].startswith("198.51.100.7 is an Ubuntu build:")
