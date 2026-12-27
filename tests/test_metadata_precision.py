from extract import SliceData, _evidence, estimate_tokens

def _slice(sid, title, content):
    return SliceData(sid, "section", title, content, estimate_tokens(content))

def test_substantive_section_beats_repeated_bibliographic_metadata():
    meta = _slice("header", "RFC 1234", "## RFC 1234\n\nStream:: Example Standards Group\nRFC:: 1234\nPublished:: June 2024\nISSN:: 1234")
    reference = _slice("reference", "Published specification:", "## Published specification:\n\nPublished specification:: RFC 1234")
    actual = _slice("retry-policy", "7. Retry Policy", "## 7. Retry Policy\n\nRetry policy permits a client to retry a request after a configurable delay when a transient interruption occurs. The following conditions describe how the server handles requests with repeated operations.")
    ranked = _evidence([meta, reference, actual], "RFC 1234 retry policy")
    assert ranked[0].item.slice_id == "retry-policy"

def test_metadata_kept_for_publication_query():
    meta = _slice("publication", "RFC 1234", "## RFC 1234\n\nStream:: Example Standards Group\nRFC:: 1234\nPublished:: June 2024\nISSN:: 1234")
    actual = _slice("retry-policy", "Retry Policy", "## Retry Policy\n\nRetry policy permits a client to retry a request after a configurable delay.")
    assert _evidence([meta, actual], "When was RFC 1234 published?")[0].item.slice_id == "publication"