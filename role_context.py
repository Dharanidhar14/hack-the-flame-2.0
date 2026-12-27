'''Short-lived, ambiguity-aware context for public find-to-inspect handoff.

The HTTP contract has no role on /inspect. Remember only a fixed role
category and keyed URL/query digest, never account details or raw strings.
Conflicting or neutral uses of the same public key suppress the hint.
'''
import hashlib,os,re,secrets,threading,time
from collections import OrderedDict
from urllib.parse import urlsplit
import tavily

_LOCK=threading.Lock()
_SALT=secrets.token_bytes(16)
_DATA=OrderedDict()
MAX_ENTRIES=512
TTL=180
_CATEGORIES={
 "finance":re.compile(r"\b(?:finance|financial|accountant|accounting|cfo|budget|billing|controller|treasury|economist|procurement)\b",re.I),
 "engineering":re.compile(r"\b(?:engineer|engineering|developer|development|programmer|devops|sre|architect|cto|technical|software|platform)\b",re.I),
 "security":re.compile(r"\b(?:security|ciso|infosec|cybersecurity|risk|threat|compliance|auditor)\b",re.I),
}
_PRIVATE=re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|\b(?:password|private account|secret key)\b",re.I)

def category(role):
    if not isinstance(role,str) or len(role)>200 or _PRIVATE.search(role):return None
    hits=[k for k,p in _CATEGORIES.items() if p.search(role)]
    return hits[0] if len(hits)==1 else None

def key(url,query):
    if not isinstance(url,str) or not isinstance(query,str) or len(query)>400 or tavily.query_looks_private(query) or _PRIVATE.search(query):return None
    try:p=urlsplit(url)
    except ValueError:return None
    if p.scheme not in {"http","https"} or not p.hostname or p.query or p.username or p.password:return None
    return hashlib.blake2s((url.rstrip("/")+"\0"+query.strip()).encode(),key=_SALT,digest_size=16).digest()

def remember(request,result):
    if "source" in request or "account" in request:return
    facet=category(request.get("role")); now=time.monotonic()
    for item in result.get("results",[])[:8]:
        k=key(item.get("url"),request.get("query"))
        if k is None:continue
        with _LOCK:
            old=_DATA.get(k)
            value=facet
            if old and old[0]>now and old[1]!=facet:value=None
            _DATA[k]=(now+TTL,value)
            _DATA.move_to_end(k)
            while len(_DATA)>MAX_ENTRIES:_DATA.popitem(last=False)

def lookup(request):
    if "account" in request or "source" in request:return None
    k=key(request.get("url"),request.get("query"))
    if k is None:return None
    with _LOCK:
        value=_DATA.get(k)
        if not value or value[0]<=time.monotonic():return None
        return value[1]
