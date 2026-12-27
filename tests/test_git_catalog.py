import asyncio,time
import git_catalog
import search

def test_parse_only_exact_official_index_labels():
    raw='''<main><a href="/docs/git-alpha">alpha</a>
    <a href="/docs/git-beta">git-beta</a>
    <a href="https://evil.example/docs/git-fraud">fraud</a>
    <a href="/docs/git-lie">other text</a>
    <a href="/docs/git-bad?x=1">bad</a>
    <nav><a href="/docs/git-nav">nav</a></nav></main>'''
    assert git_catalog.parse(raw)=={"alpha":"https://git-scm.com/docs/git-alpha","beta":"https://git-scm.com/docs/git-beta"}

def test_requested_exact_command_identity():
    assert git_catalog.requested("Compare git alpha and git beta")==("alpha","beta")
    assert not git_catalog.requested("Compare GitHub and GitLab")
    assert not git_catalog.requested("git alpha as of 2020")
    assert not git_catalog.requested("ordinary unrelated text")

def test_missing_command_does_not_guess(monkeypatch):
    async def load(*args):return {"alpha":"https://git-scm.com/docs/git-alpha"}
    monkeypatch.setattr(git_catalog,"_load",load)
    result=asyncio.run(git_catalog.resolve(None,"Compare git alpha and git beta",time.monotonic()+5,"test",search.Candidate))
    assert not result
    result=asyncio.run(git_catalog.resolve(None,"What does git alpha do?",time.monotonic()+5,"test",search.Candidate))
    assert [x.url for x in result]==["https://git-scm.com/docs/git-alpha"]
