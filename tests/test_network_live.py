"""Outbound access end to end, over the real internet: refused without a grant, allowed with one, nothing else.
Skipped when offline."""

from __future__ import annotations

import socket

import pytest

from allium.profile import Profile
from allium.session import Session

from .conftest import make_repo

pytestmark = pytest.mark.sandbox

FETCH = ("python3 -c \"import urllib.request as u; print(u.urlopen('https://{host}/', timeout=15).status)\" "
         "2>&1 | tail -1")


def _online() -> bool:
    try:
        socket.create_connection(("pypi.org", 443), timeout=4).close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _online(), reason="needs internet")
def test_pypi_needs_a_grant_and_the_grant_covers_only_its_host(tmp_path, state, staged_ready):
    s, _, _ = Session.open(make_repo(tmp_path / "ws", {"a": "a\n"}))
    no = s.exec(FETCH.format(host="pypi.org"), Profile(timeout=60))
    assert "403" in no.result.stdout and no.net_refusals and "pypi.org:443" in no.net_refusals[0]
    yes = s.exec(FETCH.format(host="pypi.org"), Profile(timeout=60), net=["pypi.org"])
    assert yes.result.stdout.strip() == "200", yes.result.stdout + yes.result.stderr
    other = s.exec(FETCH.format(host="example.com"), Profile(timeout=60), net=["pypi.org"])
    assert "403" in other.result.stdout and "example.com:443" in other.net_refusals[0]
    s.discard()
