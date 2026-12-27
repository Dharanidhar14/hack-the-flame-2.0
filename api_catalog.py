"""Exact public Sphinx object leads. No inventory text is used as evidence."""
import asyncio
import re
import time
import zlib

import aiohttp

import tavily

ROOTS = {
    "pandas": ("pandas", "https://pandas.pydata.org/docs/"),
    "scipy": ("SciPy", "https://docs.scipy.org/doc/scipy/"),
    "matplotlib": ("Matplotlib", "https://matplotlib.org/stable/"),
    "sklearn": ("scikit-learn", "https://scikit-learn.org/stable/"),
    "sympy": ("SymPy", "https://docs.sympy.org/latest/"),
    "pyarrow": ("Apache Arrow", "https://arrow.apache.org/docs/"),
}
WIRE, PLAIN = 750_000, 4_000_000
OBJECT = re.compile(r"(?<![\w./@-])[A-Za-z]\w*(?:\.[A-Za-z]\w*)+(?![\w]|\.\w)", re.ASCII)
PATH = re.compile(r"(?:[A-Za-z0-9_][\w.-]*/)*[A-Za-z0-9_][\w.-]*\.html", re.ASCII)
SKIP = re.compile(r"[/@:]|\b(?:pep|python|private|internal|token|password|secret|"
                  r"version\w*|histor\w*|legacy|old\w*|previous|prior|archive\w*|"
                  r"deprecated|before|since|release\w*|v?\d+(?:\.\d+)+|v\d+|(?:pandas|scipy|matplotlib|sklearn|scikit-learn|sympy|pyarrow)\s+\d+|(?:19|20)\d\d)\b", re.I)


def symbols(query):
    if SKIP.search(query) or tavily.query_looks_private(query):
        return ()
    names = tuple(dict.fromkeys(OBJECT.findall(query)))
    if len(names) not in (1, 2) or any(n.split('.')[0] not in ROOTS for n in names):
        return ()
    if len(names) == 1 and re.search(r"\b(compare|versus|vs|differences?|between)\b", query, re.I):
        return ()
    return names


def parse(data, package, wanted):
    if len(data) > WIRE:
        return {}
    project, root = ROOTS[package]
    try:
        fmt, title, version, codec, body = data.split(b'\n', 4)
        if (fmt != b'# Sphinx inventory version 2' or title != f'# Project: {project}'.encode()
                or not re.fullmatch(rb'# Version: [\w.+-]{1,64}', version)
                or codec != b'# The remainder of this file is compressed using zlib.'):
            return {}
        stream = zlib.decompressobj()
        plain = stream.decompress(body, PLAIN + 1)
        if len(plain) > PLAIN or not stream.eof or stream.unused_data or plain.count(b'\n') > 50000:
            return {}
        found = {}
        for row in plain.decode('utf8').split('\n'):
            if not row or len(row) > 4096:
                continue
            parts = row.split(None, 4)
            if len(parts) != 5 or parts[0] not in wanted:
                continue
            name, kind, priority, uri, _ = parts
            if kind not in {'py:class', 'py:function', 'py:method', 'py:attribute'}:
                continue
            path, _, anchor = uri.partition('#')
            if (not name.startswith(package + '.') or not PATH.fullmatch(path)
                    or anchor not in ('', '$', name) or not re.fullmatch(r'-?\d+', priority)
                    or name in found):
                return {}
            found[name] = root + path
        return found
    except (ValueError, zlib.error):
        return {}


async def _load(session, package, names, agent):
    async with session.get(ROOTS[package][1] + 'objects.inv', allow_redirects=False,
                           auto_decompress=False, headers={'Accept-Encoding': 'identity',
                                                          'User-Agent': agent}) as response:
        if response.status != 200 or (response.content_length or 0) > WIRE:
            return {}
        data = bytearray()
        async for chunk in response.content.iter_chunked(16384):
            if len(data) + len(chunk) > WIRE:
                return {}
            data.extend(chunk)
        return await asyncio.to_thread(parse, bytes(data), package, names)


async def lookup(session, names, deadline, agent):
    if not names:
        return {}
    packages = {n.split('.')[0] for n in names}
    try:
        async with asyncio.timeout(min(2.5, deadline - time.monotonic())):
            pools = await asyncio.gather(*(_load(session, p, names, agent) for p in packages),
                                         return_exceptions=True)
        hits = {n: u for pool in pools if isinstance(pool, dict) for n, u in pool.items()}
        if set(hits) == set(names) and len(set(hits.values())) == len(names):
            return {hits[n]: n for n in names}
    except (TimeoutError, aiohttp.ClientError, OSError):
        pass
    return {}



def generic_definition_pair(query,names):
    if len(names)!=2:return False
    residual=query
    for name in names:
        residual=re.sub(r'(?<![\w.])'+re.escape(name)+r'(?![\w]|\.\w)',' ',residual)
    if re.search(r'\d|[=<>]',residual):return False
    remaining=set(re.findall(r'[a-z]+',residual.casefold()))
    generic={'compare','comparison','and','versus','vs','between','difference','differences','what','does','do','each','the','both','function','functions','method','methods','plot','plots','create','creates','remove','removes','describe','explain','purpose','use','used','for','of','is','are','in','a','an','to','how','they','differ'}
    return bool(remaining and remaining<=generic and remaining&{'compare','comparison','difference','differences','versus','vs','what','describe','explain'})


def generated_definition_pair(query,names):
    # Known public SciPy documentation URL format. These are candidate
    # addresses only: actual exact signature and definition must be fetched.
    if not generic_definition_pair(query,names) or not all(n.startswith("scipy.") for n in names):
        return {}
    return {"https://docs.scipy.org/doc/scipy/reference/generated/"+name+".html":name for name in names}
