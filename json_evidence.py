"""Bounded structured JSON evidence. Native values and field paths are preserved."""
from __future__ import annotations
import hashlib,json,re
from urllib.parse import urlsplit

MAX_INPUT=1_500_000
MAX_RECORDS=1200
MAX_RECORD_CHARS=1800
MAX_TOTAL=2_000_000
_LABELS=("id","name","title","knownName","fullName","version","tag_name","symbol","key","code","slug","date","year","awardYear","category","dateAwarded")
_SCALAR=(str,int,float,bool,type(None))

def _encode(v):
    return json.dumps(v,ensure_ascii=False,indent=2,separators=(",",": "))

def _path_component(s):
    return "."+s if re.fullmatch(r"[A-Za-z_][\w-]{0,80}",s) else "["+json.dumps(s,ensure_ascii=False)+"]"

def _identity(obj):
    if not isinstance(obj,dict):return {}
    return {k:obj[k] for k in _LABELS if k in obj and isinstance(obj[k],(_SCALAR+(dict,))) and len(_encode(obj[k]))<=120}

def _label(path,obj):
    identity=_identity(obj)
    parts=[str(v) for v in identity.values() if v is not None and len(str(v))<=75][:3]
    return ("JSON "+path+(" — "+" / ".join(parts) if parts else ""))[:180]

def build(raw,url,SliceData,ParsedDocument,sanitize_block,estimate_tokens,make_warning,dedupe_warnings,has_injection):
    if not isinstance(raw,str) or len(raw)>MAX_INPUT:return None
    try:data=json.loads(raw)
    except (ValueError,TypeError,RecursionError):return None
    if not isinstance(data,(dict,list)):return None
    slices=[];warnings=[];count=0;partial=False;index_map={}
    max_depth=7

    def add(path,value,parent=None,projected=False):
        nonlocal count,partial
        if len(slices)>=MAX_RECORDS or count>=MAX_TOTAL:
            partial=True;return None
        try:
            literal=_encode(value)
            if len(literal)>MAX_RECORD_CHARS:
                partial=True;return None
            identity=parent or {}
            # A containing record's identity is separately labelled rather
            # than silently copied as though it belonged to the child object.
            prefix=f"JSON path: {path[:300]}"
            if projected:prefix+=" (selected fields of the record)"
            if identity:prefix+="\nContaining record identity: "+json.dumps(identity,ensure_ascii=False)
            text=prefix+"\n\n"+literal
            title=_label(path,value)
            safe_title="JSON data" if has_injection(title) else title
            safe,qc,qtc=sanitize_block(text,context_text="JSON response")
            warns=[]
            if qc:warns.append(make_warning("injection",f"Quarantined {qc} untrusted directive(s) in JSON data."))
            if qtc:warns.append(make_warning("injection","Preserved quoted instruction-like text as inert evidence data."))
            if has_injection(title):warns.append(make_warning("injection","Quarantined directive text in JSON record title."))
            if not safe.strip():return None
            sid="json-r-"+hashlib.blake2s((path+"\0"+literal+"\0"+json.dumps(identity,ensure_ascii=False)).encode("utf8"),digest_size=10).hexdigest()
            count+=len(safe)
            slices.append(SliceData(sid,"section",safe_title,safe,estimate_tokens(safe),warnings=dedupe_warnings(warns),search_blob=(safe_title+" "+safe).casefold(),order=len(slices)))
            warnings.extend(warns)
            return sid
        except (ValueError,TypeError,RecursionError):
            partial=True;return None

    def walk(value,path,depth,parent=None):
        nonlocal partial
        if len(slices)>=MAX_RECORDS or count>=MAX_TOTAL:
            partial=True;return
        if depth>max_depth or len(path)>300:
            partial=True;return
        try:encoded=_encode(value)
        except (ValueError,TypeError,RecursionError):partial=True;return
        if isinstance(value,list) and value and any(isinstance(x,(dict,list)) for x in value):
            # Arrays of records stay separate even for small lists.
            for i,item in enumerate(value):
                if len(slices)>=MAX_RECORDS or count>=MAX_TOTAL:partial=True;break
                item_path=f"{path}[{i}]"
                if isinstance(item,dict) and len(_encode(item))<=MAX_RECORD_CHARS:
                    sid=add(item_path,item,parent)
                    key=item.get("version") if isinstance(item.get("version"),str) else item.get("name")
                    stamp=str(item.get("date") or item.get("release_date") or "")[:10]
                    lts=isinstance(item.get("lts"),str) and bool(item["lts"])
                    stable=item.get("is_published",True) is True and item.get("pre_release",False) is False
                    if path=="$" and sid and isinstance(key,str) and stamp and stable:
                        index_map[(key,stamp,lts)]=sid
                else:walk(item,item_path,depth+1,parent)
            return
        if len(encoded)<=MAX_RECORD_CHARS:
            add(path,value,parent)
            return
        if isinstance(value,dict):
            own=_identity(value) or parent
            group={}
            def flush():
                nonlocal group
                if group:
                    add(path+_path_component(next(iter(group))),group,parent,True)
                    group={}
            for k,v in value.items():
                if len(slices)>=MAX_RECORDS or count>=MAX_TOTAL:partial=True;break
                key_path=path+_path_component(k)
                # A large or record-like child receives its own path.
                if (isinstance(v,(dict,list)) and (len(_encode(v))>500 or isinstance(v,list) and any(isinstance(x,dict) for x in v))) or len(_encode({k:v}))>MAX_RECORD_CHARS:
                    flush();walk(v,key_path,depth+1,own)
                else:
                    tentative={**group,k:v}
                    if len(_encode(tentative))>MAX_RECORD_CHARS:flush()
                    group[k]=v
            flush()
            return
        if isinstance(value,list):
            group=[];start=0
            for i,item in enumerate(value):
                if len(slices)>=MAX_RECORDS or count>=MAX_TOTAL:partial=True;break
                if len(_encode(item))>MAX_RECORD_CHARS:
                    if group:add(f"{path}[{start}:{i}]",group,parent);group=[]
                    walk(item,f"{path}[{i}]",depth+1,parent)
                    start=i+1
                elif len(_encode(group+[item]))>MAX_RECORD_CHARS:
                    add(f"{path}[{start}:{i}]",group,parent);group=[item];start=i
                else:
                    if not group:start=i
                    group.append(item)
            if group:add(f"{path}[{start}:{start+len(group)}]",group,parent)
            return
        if isinstance(value,str):
            # Long field: preserve contiguous original value text with
            # explicit offsets. JSON escaping cannot change logical value.
            start=0
            while start<len(value):
                if len(slices)>=MAX_RECORDS or count>=MAX_TOTAL:partial=True;break
                end=min(start+850,len(value))
                while len(_encode(value[start:end]))>MAX_RECORD_CHARS and end>start+1:end=start+(end-start)//2
                add(f"{path}[chars {start}:{end}]",value[start:end],parent)
                start=end
            return
        partial=True
    walk(data,"$",0)
    if not slices:return None
    if partial:warnings.append(make_warning("partial","Structured JSON exceeded bounded record, depth or size limits; some data omitted."))
    # A compact document model for query ranking; real source index records
    # get typed release-date selection rather than a guessed latest row.
    doc=ParsedDocument(url=url,page_title="JSON response",date=None,slices=slices,warnings=dedupe_warnings(warnings))
    import patch_catalog
    project=next((k for k,v in patch_catalog.INDEX.items() if k in {"node","python"} and v==url),None)
    if project and index_map:
        doc.json_release_rows=patch_catalog.parse(project,raw)
        doc.json_release_map=index_map
        doc.page_title=f"{patch_catalog.NAMES[project]} official release index"
    return doc

def release_record(doc,query,ranked):
    rows=getattr(doc,"json_release_rows",None)
    mapping=getattr(doc,"json_release_map",None)
    if not rows or not mapping:return None
    import patch_catalog
    sel=patch_catalog.intent(query)
    if not sel:return None
    chosen=patch_catalog.pick(rows,sel)
    if not chosen:return None
    key=("v"+chosen.number) if chosen.project=="node" else "Python "+chosen.number
    sid=mapping.get((key,chosen.stamp.isoformat(),chosen.lts))
    for e in ranked:
        if e.item.slice_id==sid and not any(w.get("code") in {"injection","partial"} for w in e.item.warnings):return e
    return None
