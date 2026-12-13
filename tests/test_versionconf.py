"""v1.36.0: version_confidence. A server whose version is a distro build's
(RHEL, Ubuntu...) gets its CVE matches labeled distro_build: backported
fixes keep the old version, so the matches are usually already fixed (the
226 RHEL 8 matches on one Corporate Tools server). A label only: no CVE is
dropped. Nothing is sent: the label comes from data MONOMI already has."""

import pytest

from monomi import internetdb, versionconf
from monomi.versionconf import CONFIRMED, DISTRO, UNVERIFIABLE

APACHE = "cpe:/a:apache:http_server:2.4.37"


# --- from Shodan's CPEs ------------------------------------------------------

def test_the_corporate_tools_case_rhel8_is_a_distro_build():
    got = versionconf.classify([APACHE, "cpe:/a:openbsd:openssh:8.0", "cpe:/o:redhat:enterprise_linux:8"])
    assert got["level"] == DISTRO and got["distro"] == "Red Hat Enterprise Linux"
    assert "cpe:/o:redhat:enterprise_linux:8" in got["why"] and "backports" in got["why"]


@pytest.mark.parametrize("os_cpe, name", [
    ("cpe:/o:centos:centos:7", "CentOS"), ("cpe:/o:rockylinux:rocky_linux:9", "Rocky Linux"),
    ("cpe:/o:almalinux:almalinux:9", "AlmaLinux"), ("cpe:/o:oracle:linux:8", "Oracle Linux"),
    ("cpe:/o:amazon:linux_2", "Amazon Linux 2"), ("cpe:/o:canonical:ubuntu_linux:22.04", "Ubuntu"),
    ("cpe:/o:debian:debian_linux:12", "Debian"), ("cpe:/o:suse:linux_enterprise_server:15", "SUSE Linux Enterprise"),
])
def test_every_backporting_distro(os_cpe, name):
    assert versionconf.classify([APACHE, os_cpe]) == {**versionconf.classify([APACHE, os_cpe]),
                                                      "level": DISTRO, "distro": name}


def test_the_cpe_2_3_form_reads_the_same():
    assert versionconf.classify(["cpe:2.3:o:redhat:enterprise_linux:8:*:*:*:*:*:*:*"])["level"] == DISTRO


def test_a_versioned_product_with_no_distro_marker_is_confirmed():
    got = versionconf.classify(["cpe:/a:nginx:nginx:1.18.0"])
    assert got["level"] == CONFIRMED and got["distro"] is None and "nginx:1.18.0" in got["why"]


@pytest.mark.parametrize("cpes", [[], ["cpe:/a:apache:http_server"], ["cpe:/a:apache:http_server:*"],
                                  ["cpe:/o:linux:linux_kernel"], ["not a cpe"]])
def test_nothing_versioned_is_unverifiable(cpes):
    assert versionconf.classify(cpes)["level"] == UNVERIFIABLE


def test_a_lookalike_vendor_doesnt_count():
    # Only whole CPE parts: "redhatx" is not Red Hat, and an application CPE
    # (part "a") naming a distro product isn't the server's OS
    assert versionconf.classify([APACHE, "cpe:/o:redhatx:enterprise_linux:8"])["level"] == CONFIRMED
    assert versionconf.classify([APACHE, "cpe:/a:canonical:ubuntu_linux:22.04"])["level"] == CONFIRMED


# --- from fingerprint headers -------------------------------------------------

@pytest.mark.parametrize("header, name", [
    ("Apache/2.4.37 (Red Hat Enterprise Linux)", "Red Hat Enterprise Linux"),
    ("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips", "CentOS"),
    ("nginx/1.18.0 (Ubuntu)", "Ubuntu"),
    ("PHP/7.2.24-0ubuntu0.18.04.17", "Ubuntu"),
    ("Apache/2.4.56 (Debian)", "Debian"),
    ("PHP/8.2.7-1~deb12u1", "Debian"),
    ("Apache/2.4.58 (Amazon Linux)", "Amazon Linux"),
])
def test_a_header_naming_a_distro_marks_a_distro_build(header, name):
    got = versionconf.classify(["cpe:/a:apache:http_server:2.4.37"], [header])
    assert got["level"] == DISTRO and got["distro"] == name and header[:40] in got["why"]


def test_a_plain_upstream_header_stays_confirmed():
    assert versionconf.classify(["cpe:/a:nginx:nginx:1.25.3"], ["nginx/1.25.3"])["level"] == CONFIRMED


# --- in the scan ---------------------------------------------------------------

def scan(monkeypatch, shodan):
    monkeypatch.setattr(internetdb, "lookup_one", lambda ip: dict(shodan))
    return internetdb.lookup({"hosts": {"ats-api.corp.test": {"ips": ["194.67.193.73"]}},
                              "ip_info": {"194.67.193.73": {"provider": "MFI-AS"}}})


def test_lookup_labels_every_server_that_has_cves(monkeypatch):
    got = scan(monkeypatch, {"ports": [443], "vulns": ["CVE-2021-44790"], "tags": [],
                             "cpes": [APACHE, "cpe:/o:redhat:enterprise_linux:8"]})
    d = got["ips"]["194.67.193.73"]
    assert d["version_confidence"]["level"] == DISTRO
    assert got["unique_cves"] == ["CVE-2021-44790"]          # a label only: nothing dropped


def test_a_server_without_cves_gets_no_label(monkeypatch):
    got = scan(monkeypatch, {"ports": [443], "vulns": [], "tags": [], "cpes": [APACHE]})
    assert "version_confidence" not in got["ips"]["194.67.193.73"]


def results_with(cpes, headers):
    return {"exposure": {"ips": {"1.2.3.4": {"vulns": ["CVE-2021-44790"], "cpes": cpes, "hosts": ["www.corp.test"],
                                             "version_confidence": versionconf.classify(cpes)}}},
            "fingerprint": {"hosts": {"www.corp.test": {"headers": headers}}}}


def test_fingerprint_headers_turn_a_confirmed_server_into_a_distro_build():
    r = results_with([APACHE], {"server": "Apache/2.4.37 (Red Hat Enterprise Linux)", "x-frame-options": "DENY"})
    assert versionconf.refine(r) == 1
    assert r["exposure"]["ips"]["1.2.3.4"]["version_confidence"]["level"] == DISTRO


def test_refine_never_weakens_a_distro_build_and_ignores_other_headers():
    r = results_with([APACHE, "cpe:/o:canonical:ubuntu_linux:22.04"], {"server": "nginx/1.25.3"})
    assert versionconf.refine(r) == 0
    assert r["exposure"]["ips"]["1.2.3.4"]["version_confidence"]["distro"] == "Ubuntu"
    r = results_with([APACHE], {"x-note": "made on Ubuntu"})        # not a software-naming header
    assert versionconf.refine(r) == 0


def test_refine_without_a_fingerprint_does_nothing():
    assert versionconf.refine({"exposure": {"ips": {}}}) == 0 and versionconf.refine({}) == 0


def test_the_terminal_names_the_distro_builds():
    from monomi import cli
    own = [{"vulns": ["CVE-1", "CVE-2"], "version_confidence": versionconf.classify(
        [APACHE, "cpe:/o:redhat:enterprise_linux:8"])},
           {"vulns": ["CVE-3"], "version_confidence": versionconf.classify(["cpe:/a:nginx:nginx:1.18.0"])}]
    note = cli.distro_note(own)
    assert note.startswith("1 of these servers are distro builds (Red Hat Enterprise Linux): their 2 CVE match(es)")
    assert cli.distro_note(own[1:]) is None


# --- v1.36.1: frozen versions (Shodan names no OS) -----------------------------

ATS_API = ["cpe:/a:openssl:openssl:1.1.1k", "cpe:/a:apache:http_server:2.4.37", "cpe:/a:modwsgi:mod_wsgi:4.6.4",
           "cpe:/a:python:python:3.6", "cpe:/a:amazon:elastic_load_balancing"]


def test_the_real_corporate_tools_server_is_a_likely_rhel8_build():
    # Shodan's exact CPEs for the server with 226 CVEs: no OS named at all
    got = versionconf.classify(ATS_API)
    assert got["level"] == DISTRO and got["distro"].startswith("Red Hat Enterprise Linux 8")
    assert "openssl 1.1.1k" in got["why"] and "http_server 2.4.37" in got["why"] and "likely" in got["why"]


def test_one_frozen_version_alone_proves_nothing():
    assert versionconf.classify(["cpe:/a:apache:http_server:2.4.37"])["level"] == CONFIRMED
    assert versionconf.classify(["cpe:/a:apache:http_server:2.4.37", "cpe:/a:nginx:nginx:1.25.3"])["level"] == CONFIRMED


def test_openssh_patch_suffix_and_rhel7():
    got = versionconf.classify(["cpe:/a:openbsd:openssh:7.4p1", "cpe:/a:apache:http_server:2.4.6"])
    assert got["level"] == DISTRO and got["distro"].startswith("Red Hat Enterprise Linux 7")


def test_matches_from_different_releases_dont_add_up():
    # one RHEL 7 version + one RHEL 8 version is not two of either
    assert versionconf.classify(["cpe:/a:apache:http_server:2.4.6", "cpe:/a:openssl:openssl:1.1.1k"])["level"] == CONFIRMED


def test_an_os_cpe_still_wins_over_frozen_versions():
    got = versionconf.classify(ATS_API + ["cpe:/o:canonical:ubuntu_linux:20.04"])
    assert got["distro"] == "Ubuntu"


def test_the_terminal_uses_the_short_distro_name():
    from monomi import cli
    note = cli.distro_note([{"vulns": ["CVE-1"] * 3, "version_confidence": versionconf.classify(ATS_API)}])
    assert "(Red Hat Enterprise Linux 8)" in note and "rebuild" not in note
