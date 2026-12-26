import asyncio
import time
import zlib

import pytest
import api_catalog as c
import search as s


def inventory(row, project="SciPy"):
    return (f"# Sphinx inventory version 2\n# Project: {project}\n# Version: 1.2\n"
            "# The remainder of this file is compressed using zlib.\n").encode() + zlib.compress(row)


NAME = "scipy.demo"
ROW = b"scipy.demo py:function 1 ref/demo.html#$ -\n"


def parse(data):
    return c.parse(data, "scipy", (NAME,))


def test_exact():
    assert parse(inventory(ROW)) == {NAME: c.ROOTS['scipy'][1] + 'ref/demo.html'}
    assert not parse(inventory(ROW, "Fake"))
    assert not parse(inventory(ROW + ROW))
    assert not parse(inventory(ROW.replace(b"py:function", b"py:data")))
    assert not parse(inventory(ROW.replace(b"scipy.demo", b"scipy.demo2")))
    assert not parse(inventory(ROW)[:-2])
    assert not parse(inventory(ROW) + b"extra")
    assert not parse(inventory(ROW + b"x" * (c.PLAIN + 1)))
    assert not parse(b"x" * (c.WIRE + 1))


@pytest.mark.parametrize("path", ["../x.html", "/x.html", "//evil.test/a.html",
                           "https://evil.test/a.html", "foo%2fbar.html", "a\\b.html", "a?b.html"])
def test_confined(path):
    assert not parse(inventory(ROW.replace(b"ref/demo.html", path.encode())))


@pytest.mark.parametrize("q", ["scipy.demo in v2.1", "historic scipy.demo", "scipy.demo 1.4",
                          "pd.demo", "scipy.demo vs other.call", "private scipy.demo",
                          "scipy.demo vs unknown", "scipy._hidden", "Python 3.13 scipy.demo",
                          "scipy.demo for PEP 8", "https://scipy.demo"])
def test_skip(q):
    assert not c.symbols(q)


def test_signature():
    hit = {"why": "Returns a sorted array containing unique elements."}
    html = '<main><dl><dt id="scipy.demo">scipy.demo()</dt><dd><p>Returns a sorted array containing unique elements.</p></dd></dl></main>'
    page = s.read_page(html, NAME)
    assert s._catalog_verified(NAME, page, hit)
    assert not s._catalog_verified("scipy.demo2", page, hit)
    assert not s._catalog_verified(NAME, s.read_page(html.replace("<dl>", "<dl hidden>"), NAME), hit)
    assert not s._catalog_verified(NAME, page, {"why": "Preview only. Title or URL match only."})


def test_lookup(monkeypatch):
    calls = []
    async def load(session, package, names, agent):
        calls.append(package)
        return {n: c.ROOTS[package][1] + "same.html" for n in names if n.startswith(package + '.')}
    monkeypatch.setattr(c, "_load", load)
    def lookup(q):
        return asyncio.run(c.lookup(None, c.symbols(q), time.monotonic()+2, "agent"))
    assert not lookup("scipy.demo vs scipy.other")
    assert calls == ["scipy"]
    assert len(lookup("scipy.demo vs pandas.other")) == 2
    assert len(calls) == 3



@pytest.mark.parametrize("complete", [True, False])
def test_shortcut_requires_all(monkeypatch, complete):
    names = ("scipy.demo", "scipy.extra")
    urls = {c.ROOTS["scipy"][1] + n + ".html": n for n in names}
    calls = []

    async def lookup(*args):
        return urls

    async def fetch(session, lead, deadline):
        if lead.title == names[1] and not complete:
            return None
        return s.Page(lead.title, [s.Passage("Compare scipy demo extra default option is true", "")],
                      None, False, final_url=lead.url, catalog_symbol=lead.title)

    async def discover(query, hint, *, deadline, official_leads):
        calls.append(len(official_leads))
        return official_leads

    monkeypatch.setattr(c, "lookup", lookup)
    monkeypatch.setattr(s, "_catalog_page", fetch)
    monkeypatch.setattr(s, "discover_public", discover)
    result = asyncio.run(s.find(dict(query="Compare scipy.demo and scipy.extra default option",
                                     role=None, freshness=None)))
    assert calls == ([] if complete else [1])
    assert len(result["results"]) == (2 if complete else 1)


def test_inventory_redirect():
    class Response:
        status = 302

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    class Session:
        def get(self, url, **kw):
            assert url == c.ROOTS['scipy'][1] + 'objects.inv'
            assert not kw['allow_redirects'] and not kw['auto_decompress']
            return Response()

    assert not asyncio.run(c._load(Session(), 'scipy', (NAME,), 'test'))

