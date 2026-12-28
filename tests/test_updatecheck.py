"""orcs update-check: só informa. Nenhum teste usa rede (payload sintético)."""
import pytest

from orcs import updatecheck
from orcs.updatecheck import UpdateCheckError, check, evaluate, parse_version

PAYLOAD = {"tag_name": "v0.12.0", "name": "ORCS 0.12.0",
           "html_url": "https://github.com/acbritoj92/ORCS/releases/tag/v0.12.0"}


def test_new_version_available():
    info = evaluate(PAYLOAD, "0.11.0")
    assert info.update_available and info.latest == "0.12.0" and info.current == "0.11.0"
    assert info.url.endswith("/v0.12.0")


def test_up_to_date_and_ahead_of_release():
    assert not evaluate(PAYLOAD, "0.12.0").update_available
    assert not evaluate(PAYLOAD, "0.13.0").update_available   # dev à frente: sem "downgrade"


def test_version_comparison_is_numeric_not_lexical():
    assert evaluate({"tag_name": "v0.10.0"}, "0.9.1").update_available
    assert parse_version("v1.2.3") == (1, 2, 3)


def test_foreign_url_is_not_disclosed_as_official():
    info = evaluate({**PAYLOAD, "html_url": "https://exemplo-malicioso.test/orcs"}, "0.11.0")
    assert info.url == ""


def test_bad_payloads_raise_clean_error():
    for payload in ({}, {"tag_name": "latest"}, {"tag_name": "v1.2"}, [], None):
        with pytest.raises(UpdateCheckError):
            evaluate(payload, "0.11.0")


def test_check_with_injected_fetcher_never_downloads():
    info = check("0.11.0", fetcher=lambda: PAYLOAD)
    assert info.update_available


def test_fetch_failure_is_clean_error():
    class Opener:
        def open(self, req, timeout=None):
            raise OSError("sem rede")
    with pytest.raises(UpdateCheckError):
        updatecheck.fetch_latest(opener=Opener())


def test_oversized_response_refused():
    class Resp:
        def read(self, n):
            return b"x" * n
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    class Opener:
        def open(self, req, timeout=None):
            return Resp()
    with pytest.raises(UpdateCheckError):
        updatecheck.fetch_latest(opener=Opener())
