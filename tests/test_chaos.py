"""v1.37.0: ProjectDiscovery Chaos, a keyed subdomain source. Fake HTTP
answers only: no test reaches the real service."""

import pytest
import requests

from monomi import cli, keys
from monomi.collectors import chaos, pacing
from test_sources import Resp, web

REAL_FETCH = chaos.fetch_raw          # conftest.py switches it off for every test
D = "example.test"


@pytest.fixture
def keyed(monkeypatch):
    monkeypatch.setattr(chaos, "fetch_raw", REAL_FETCH)
    monkeypatch.setenv(chaos.KEY_VAR, "test-key")


def test_prefixes_become_hostnames():
    assert chaos.full_names(["1.dev", "*", "*.cfe", "", "api.example.test", "WWW."], D) == [
        "1.dev.example.test", "*.example.test", "*.cfe.example.test", "example.test",
        "api.example.test", "www.example.test"]


def test_collect_reads_the_documented_answer(monkeypatch, keyed):
    calls = web(monkeypatch, Resp(200, {"domain": D, "subdomains": ["*", "*.cfe", "1.dev", "api"], "count": 4}))
    got = chaos.collect(D)
    assert got["source"] == "chaos" and got["names_seen"] == 4
    # wildcards turn into the name they cover, like a certificate's; the apex is the target itself
    assert got["subdomains"] == ["1.dev.example.test", "api.example.test", "cfe.example.test", "example.test"]
    assert calls[0]["url"] == "https://dns.projectdiscovery.io/dns/example.test/subdomains"
    assert calls[0]["headers"]["Authorization"] == "test-key"


def test_not_in_the_dataset_is_an_empty_list(monkeypatch, keyed):
    web(monkeypatch, Resp(404))
    assert chaos.collect(D)["subdomains"] == []
    web(monkeypatch, Resp(200, {"domain": D, "count": 0}))
    assert chaos.collect(D)["subdomains"] == []


@pytest.mark.parametrize("answer, words", [
    (Resp(401), "refused the key in PDCP_API_KEY"),
    (Resp(403), "refused the key in PDCP_API_KEY"),
    (Resp(500), "returned HTTP 500"),
    (Resp(200, None), "invalid JSON"),
    (Resp(200, {"domain": D, "something": []}), "without a list of subdomains"),
])
def test_bad_answers_fail_the_source(monkeypatch, keyed, answer, words):
    web(monkeypatch, answer)
    with pytest.raises(RuntimeError, match=words):
        chaos.collect(D)


def test_429_cools_down(monkeypatch, keyed):
    web(monkeypatch, Resp(429))
    with pytest.raises(RuntimeError, match="rate limit"):
        chaos.collect(D)
    assert pacing.CHAOS.status()["cooldown_until"] is not None


def test_a_network_error_is_reported(monkeypatch, keyed):
    def broken(*a, **kw):
        raise requests.ConnectionError("no route")
    monkeypatch.setattr(requests, "get", broken)
    with pytest.raises(RuntimeError, match="Chaos request failed"):
        chaos.collect(D)


# --- in a scan --------------------------------------------------------------------

def fake_sources(monkeypatch):
    def fake(name, **extra):
        return lambda domain, **kw: {"source": name, "collected_at": "t", "subdomain_count": 1,
                                     "subdomains": [f"{name.replace('.', '-')}.example.test"], **extra}
    for module, name, seen in ((cli.crtsh, "crt.sh", "certificates_seen"),
                               (cli.crtsh_db, "crt.sh database", "certificates_seen"),
                               (cli.certspotter, "certspotter", "certificates_seen"),
                               (cli.otx, "otx", "records_seen"), (cli.subcenter, "subdomain.center", "names_seen"),
                               (cli.hackertarget, "hackertarget", "records_seen"),
                               (cli.anubis, "anubisdb", "names_seen")):
        monkeypatch.setattr(module, "collect", fake(name, **{seen: 1}))
    monkeypatch.setattr(cli.chaos, "collect", fake("chaos", names_seen=9))


def test_without_a_key_chaos_doesnt_run_and_isnt_a_failure(monkeypatch, capsys):
    fake_sources(monkeypatch)
    results = {"sources": {}, "errors": {}}
    cli.collect_ct(results, D)
    out = capsys.readouterr().out
    assert "chaos" not in results["sources"] and "Chaos" not in results["errors"]
    assert "Chaos" not in out
    fresh, partial, notes = cli.history_input(results)
    assert "chaos" not in fresh and "chaos" not in notes          # nothing "Not complete" about it


def test_with_a_key_chaos_runs_with_the_others(monkeypatch, capsys):
    fake_sources(monkeypatch)
    monkeypatch.setenv(chaos.KEY_VAR, "test-key")
    results = {"sources": {}, "errors": {}}
    cli.collect_ct(results, D)
    out = capsys.readouterr().out
    assert "AnubisDB, Chaos, in parallel" in out
    assert "Chaos: 9 names listed -> 1 hostnames" in out
    assert results["sources"]["chaos"]["subdomains"] == ["chaos.example.test"]
    fresh, _, _ = cli.history_input(results)
    assert fresh["chaos"] == ["chaos.example.test"]                # its own history list


def test_a_failed_chaos_is_named_like_any_source(monkeypatch, capsys):
    fake_sources(monkeypatch)
    monkeypatch.setenv(chaos.KEY_VAR, "test-key")

    def down(domain, **kw):
        raise RuntimeError("Chaos refused the key in PDCP_API_KEY (HTTP 401)")
    monkeypatch.setattr(cli.chaos, "collect", down)
    results = {"sources": {}, "errors": {}}
    cli.collect_ct(results, D)
    assert "refused the key" in results["errors"]["Chaos"]
    _, _, notes = cli.history_input(results)
    assert "chaos" in notes                                         # a key that fails is a real gap


def test_the_key_file_carries_it():
    assert "PDCP_API_KEY" in keys.USED and "PDCP_API_KEY" in keys.SUITE


# --- doctor ------------------------------------------------------------------------

def test_doctor_without_a_key_says_optional():
    from monomi import doctor
    r = doctor.check_chaos()
    assert r["status"] == doctor.OK and "not used" in r["detail"] and "optional" in r["detail"]


@pytest.mark.parametrize("status, level, words", [(200, "ok", "reachable"), (404, "ok", "reachable"),
                                                  (401, "warn", "refused the key"), (429, "warn", "rate limited")])
def test_doctor_with_a_key_checks_it(monkeypatch, status, level, words):
    from monomi import doctor
    monkeypatch.setenv(chaos.KEY_VAR, "test-key")
    calls = web(monkeypatch, Resp(status, {"subdomains": 1}))
    r = doctor.check_chaos()
    assert r["status"] == level and words in r["detail"]
    assert calls[0]["url"].endswith("/dns/example.com") and calls[0]["headers"]["Authorization"] == "test-key"
