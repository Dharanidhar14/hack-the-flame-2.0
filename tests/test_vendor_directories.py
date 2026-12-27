import asyncio
import vendor_directories as v
from search import Candidate

GH="""/en
/en/actions/reference/security
/en/actions/reference/security/secure-use
/en/actions/reference/limits
/en/billing/concepts/product-billing/github-actions
/en/codespaces/reference/security-in-github-codespaces
/en/actions/reference/limits?redirect=evil
/en/actions/../limits
/en/actions/reference/security/https://evil.example
/en/other/reference/limits
"""
VC="""# Vercel documentation
- [Functions Limits](/docs/functions/limitations) | Summary:
- [Functions Pricing](/docs/functions/usage-and-pricing) | Summary:
- [Legacy Pricing](/docs/functions/legacy-pricing) | Summary:
- [Functions Pricing](https://evil.example/docs/functions/pricing) | Summary:
- [Functions Pricing](/docs/other/pricing) | Summary:
"""
def test_github_actual_page_list_and_no_directory_hub():
    assert v.candidates(GH,"github",("actions",),"pricing",Candidate)[0].url.endswith("/github-actions")
    assert [x.url for x in v.candidates(GH,"github",("actions",),"limits",Candidate)]==["https://docs.github.com/en/actions/reference/limits"]
    assert [x.url for x in v.candidates(GH,"github",("actions",),"isolation",Candidate)]==["https://docs.github.com/en/actions/reference/security/secure-use"]

def test_vercel_only_first_party_product_and_current():
    assert [x.url for x in v.candidates(VC,"vercel",("functions",),"pricing",Candidate)]==["https://vercel.com/docs/functions/usage-and-pricing"]
    assert [x.url for x in v.candidates(VC,"vercel",("functions",),"limits",Candidate)]==["https://vercel.com/docs/functions/limitations"]
    assert v.candidates(VC,"vercel",("other",),"limits",Candidate)==[]

def test_neutral_specific_and_private_queries_do_not_send(monkeypatch):
    asked=[]
    async def load(session,url,*a):
        asked.append(url)
        return GH
    monkeypatch.setattr(v,"_load",load)
    assert asyncio.run(v.resolve(None,"GitHub Actions","",99,"UA",Candidate))==[]
    for query in ("GitHub Actions latest","GitHub Actions vs GitHub Packages","GitHub Actions owner/repo","GitHub Actions account","GitHub Actions security", "Vercel Functions 2024"):
        assert asyncio.run(v.resolve(None,query,"pricing",99,"UA",Candidate))==[]
    assert asked==[]
    leads=asyncio.run(v.resolve(None,"GitHub Actions","pricing",99,"UA",Candidate))
    assert asked==[v.GITHUB]
    assert len(leads)==1 and leads[0].summary=="" and leads[0].verified_vendor_catalog

def test_exact_directories_only_and_expired_deadline():
    assert asyncio.run(v._load(None,"https://evil.example/",99,"UA"))==""
    assert asyncio.run(v._load(None,v.GITHUB,0,"UA"))==""

def test_document_limits_path_synonym():
    from facet_evidence import source_facet
    assert source_facet("https://vercel.com/docs/functions/limitations","Vercel Functions Limits","Vercel Functions")=="engineering"
