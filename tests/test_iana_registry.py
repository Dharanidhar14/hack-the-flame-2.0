import registry_catalog as r
import extract

URL="https://www.iana.org/assignments/example/example.xhtml"

def test_directory_is_actual_iana_and_exact_label():
 raw="""<a href="/assignments/media-types">Media Types</a><a href="/assignments/rtp-parameters#media-types">RTP Payload Format Media Types</a><a href="https://evil.example/assignments/media-types">Media Types</a>"""
 rows=r.parse_index(raw)
 assert r.select("What does IANA Media Types registry say about wasm?",rows)[0][0]=="https://www.iana.org/assignments/media-types"
 assert not r.select("What does another registry say?",rows)

def test_actual_row_identifier_not_header_or_unrelated_table(monkeypatch):
 monkeypatch.setenv("TRUSTSEARCH_IANA_REGISTRY","1")
 raw="""<main><h1>Example registry</h1><table><tr><th>Name</th><th>Status</th><th>Reference</th></tr><tr><td>alpha</td><td>permanent</td><td>RFC 1234</td></tr><tr><td>beta</td><td>provisional</td><td>RFC 5678</td></tr></table></main>"""
 doc=extract.extract_document_from_html(raw,URL)
 item=r.select_rows(doc,"IANA example registry alpha status and reference",extract._resolve_row_slice,extract._has_injection,extract.MAX_FOCUSED_TABLE_TOKENS)
 assert item and "alpha | permanent | RFC 1234" in item.content
 assert "beta" not in item.content
 assert not r.select_rows(doc,"IANA example registry status",extract._resolve_row_slice,extract._has_injection,extract.MAX_FOCUSED_TABLE_TOKENS)
