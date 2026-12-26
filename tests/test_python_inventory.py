import asyncio
import time
import zlib
from datetime import date
from unittest.mock import AsyncMock,patch
import pytest
import official
import python_inventory as inv
import search

BODY="""tarfile py:module 0 library/tarfile.html#module-$ -
tarfile.TarFile py:class 1 library/tarfile.html#$ -
pathlib py:module 0 library/pathlib.html#module-$ -
pathlib.Path.walk py:method 1 library/pathlib.html#$ -
asyncio py:module 0 library/asyncio.html#module-$ -
asyncio.TaskGroup py:class 1 library/asyncio-task.html#$ -
asyncio.tasks py:module 1 library/asyncio.html#$ -
decimal.Decimal.quantize py:method 1 library/decimal.html#$ -
thirdparty.Decimal.quantize py:method 1 library/thirdparty.html#$ -
bad.evil py:method 1 https://evil.example/steal.html -
bad.local py:method 1 /library/x.html -
bad.traversal py:method 1 library/../../secret.html -
bad.encoded py:method 1 library/%2e%2e/secret.html -
"""
def raw(text=BODY,version="3.12"):
    return f"# Sphinx inventory version 2\n# Project: Python\n# Version: {version}\n# The remainder of this file is compressed using zlib.\n".encode()+zlib.compress(text.encode())

@pytest.mark.parametrize("query,expected",[
 ("Python 3.12 pathlib Path.walk API","library/pathlib.html"),
 ("Python 3.12 tarfile module documentation","library/tarfile.html"),
 ("Python 3.12 asyncio TaskGroup class and how its tasks fail","library/asyncio-task.html"),
 ("Python 3.12 decimal Decimal.quantize method","library/decimal.html"),
])
def test_exact_inventory_routes(query,expected):
    hits=inv.lookup(query,raw())
    assert [u for u,_ in hits]==["https://docs.python.org/3.12/"+expected]

@pytest.mark.parametrize("query",[
 "Python 3.12 current end of life",
 "Python 3.12.1 tarfile API",
 "Python 3.12 and Python 3.13 compare tarfile API",
 "Python 3.12 Decimal.quantize method", # ambiguous suffix
 "Python 3.12 bad.evil method",
 "Python 3.12 bad.local method",
 "Python 3.12 bad.traversal method",
 "Python 3.12 bad.encoded method",
])
def test_no_unsafe_or_ambiguous_candidates(query):
    assert inv.lookup(query,raw())==[]

def test_bounded_compression_and_version_header():
    assert inv.parse_inventory(raw("X"*(inv.MAX_UNCOMPRESSED+1)),"3.12")==[]
    assert inv.parse_inventory(raw(version="3.13"),"3.12")==[]
    assert inv.parse_inventory(raw()[:-5],"3.12")==[]
    assert inv.parse_inventory(raw()+b"trailer","3.12")==[]

class Response:
    def __init__(self,body,status=200):
        self.body=body;self.status=status;self.content=self
    async def __aenter__(self):return self
    async def __aexit__(self,*args):pass
    async def iter_chunked(self,size):
        yield self.body
class Session:
    def __init__(self,status=200):
        self.calls=[];self.status=status
    def get(self,url,*,headers,allow_redirects):
        self.calls.append((str(url),headers,allow_redirects))
        return Response(raw(),self.status)

def resolve(session,q):
    return asyncio.run(official.resolve(session,q,deadline=time.monotonic()+4,user_agent="TrustSearch test",as_date_fn=date.fromisoformat,candidate_cls=search.Candidate))

def test_official_dispatch_caching_and_guard():
    official._reset_caches()
    sess=Session()
    for q in ["Python 3.12 tarfile module documentation","Python 3.12 asyncio TaskGroup API"]:
        leads,used=resolve(sess,q)
        assert used==["python"] and leads[0].url.startswith("https://docs.python.org/3.12/library/")
    assert len(sess.calls)==1
    url,headers,redirects=sess.calls[0]
    assert url=="https://docs.python.org/3.12/objects.inv"
    assert redirects is False and "Cookie" not in headers and "Authorization" not in headers
    official._reset_caches()

def test_no_retry_on_denial_and_fallback_to_original():
    official._reset_caches()
    sess=Session(403)
    q="Python 3.12 tarfile API"
    # Mock original resolver rather than network; it must run on each miss.
    with patch.object(official,"resolve_python",new_callable=AsyncMock) as fallback:
        fallback.return_value=[search.Candidate("https://docs.python.org/example","Existing fallback")]
        assert resolve(sess,q)[1]==["python"]
        assert resolve(sess,q)[1]==["python"]
        assert fallback.await_count==2
    assert len(sess.calls)==1
    official._reset_caches()

def test_missed_or_ambiguous_inventory_retains_original_dispatch():
    official._reset_caches()
    sess=Session()
    queries=[
        "Python 3.11 except* syntax and exception groups",
        "Python 3.9 dictionary union operator and version behavior",
        "Python 3.12 Decimal.quantize method", # ambiguous in fixture
        "Python 3.12 unknown module documentation",
        "PEP 584 Python 3.9 dictionary change",
        "Python 3.12 release date and security support",
    ]
    with patch.object(official,"resolve_python",new_callable=AsyncMock) as fallback:
        fallback.return_value=[search.Candidate("https://python.org/old","Original official result")]
        for q in queries:
            leads,used=resolve(sess,q)
            assert leads[0].url=="https://python.org/old" and used==["python"]
        assert fallback.await_count==len(queries)
    official._reset_caches()

def test_explicit_pep_and_version_preserves_original_companion_resolution():
    q="In Python 3.11, what did PEP 654 specify about exceptions?"
    with patch.object(official,'_fetch_json',new_callable=AsyncMock) as get:
        get.return_value={}
        asyncio.run(official.resolve_python(None,q,deadline=time.monotonic()+4,user_agent="Fixture",as_date_fn=date.fromisoformat,candidate_cls=search.Candidate))
        urls=[c.args[1] for c in get.await_args_list]
        assert official.PEPS_API_URL in urls and official.PYTHON_RELEASE_CYCLE_URL in urls
