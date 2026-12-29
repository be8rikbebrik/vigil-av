"""Vigil PE risk model. Uses only JSON feature metadata from EMBER2024."""
from pathlib import Path
import collections, hashlib, json, re, struct, sys
import lightgbm as lgb
import numpy as np
import orjson
from fetch_features import ROOT, CACHE, lines

OPT = ("major_linker_version minor_linker_version sizeof_code sizeof_initialized_data "
       "sizeof_uninitialized_data address_of_entrypoint base_of_code section_alignment "
       "major_operating_system_version minor_operating_system_version major_image_version "
       "minor_image_version major_subsystem_version minor_subsystem_version sizeof_image "
       "sizeof_headers sizeof_stack_reserve sizeof_stack_commit sizeof_heap_reserve sizeof_heap_commit").split()
DIRS = ("EXPORT IMPORT RESOURCE EXCEPTION SECURITY BASERELOC DEBUG TLS LOAD_CONFIG IAT DELAY_IMPORT COM_DESCRIPTOR").split()
COFF = ("DLL SYSTEM LARGE_ADDRESS_AWARE RELOCS_STRIPPED DEBUG_STRIPPED").split()
DLL = ("DYNAMIC_BASE NX_COMPAT NO_SEH GUARD_CF HIGH_ENTROPY_VA").split()
SECTIONS = (".text .data .rdata .reloc .rsrc .idata .pdata .tls").split()
# No hash, date of submission, family, source verdict or publisher name enters the model.
def features(obj):
    g=obj.get("general") or {}
    h=obj.get("header") or {}
    n=g.get("size",0)
    if not g.get("is_pe") or not h or not 0<n<=64*1024**2: return None
    c,o,d=h["coff"],h["optional"],h["dos"]
    if o["magic"] not in (267,523) or c["machine"] not in ("IMAGE_FILE_MACHINE_I386","IMAGE_FILE_MACHINE_AMD64"): return None
    if not (1<=c["number_of_sections"]<=96): return None
    hist=obj["histogram"]
    if len(hist)!=256 or sum(hist)!=n: return None
    direct={row["name"]:row["size"] for row in obj["datadirectories"] if "name" in row}
    sections=obj["section"]["sections"]
    names={q["name"] for q in sections}
    v=[n,d["e_lfanew"],c["number_of_sections"], c["number_of_symbols"],c["sizeof_optional_header"],
       int(o["magic"]==523),int(o["checksum"]!=0),int(o["subsystem"]=="IMAGE_SUBSYSTEM_WINDOWS_GUI"),
       int(o["subsystem"]=="IMAGE_SUBSYSTEM_WINDOWS_CUI")]
    v+=[int(name in c["characteristics"]) for name in COFF]
    v+=[int(name in o["dll_characteristics"]) for name in DLL]
    v+=[o[name] for name in OPT]
    v+=[direct.get(name,0) for name in DIRS]
    v+=[int(name in names) for name in SECTIONS]
    v+=[sum("MEM_EXECUTE" in s["props"] for s in sections),sum("MEM_WRITE" in s["props"] for s in sections)]
    v+=[count/n for count in hist]
    # Distribution of printable runs, local byte entropy, and section sizes.
    text=obj["strings"]
    nstr=text["numstrings"]
    nchars=text["printables"]
    v+=[nstr, nchars, nchars/n, nchars/max(1,nstr)]
    v+=[freq/max(1,nchars) for freq in text["printabledist"]]
    groups=obj["byteentropy"]
    norm=max(1,sum(groups))
    v+=[count/norm for count in groups]
    for j in range(5):
        if j>=len(sections): v+=[0]*4
        else:
            row=sections[j]
            v+=[row["size"],row["vsize"],row["size"]/n,row["vsize"]/n]
    assert len(v)==693
    return v

def prepare():
    rows=[]; labels=[]; ids=set()
    manifest=(ROOT/"lab"/"feature-prefixes.sha256").read_text().splitlines()
    sources=[]
    for entry in manifest:
        sha,name=entry.split()
        assert re.fullmatch(r"[a-zA-Z0-9._-]+",name)
        sources.append((name,sha))
    assert len(sources)==192
    for i,(name,sha) in enumerate(sorted(sources)):
        b=(CACHE/"ember"/name).read_bytes()
        if hashlib.sha256(b).hexdigest()!=sha: raise ValueError(name)
        samples=[]; meta=[]
        for line in lines(b):
            obj=orjson.loads(line)
            digest=obj["sha256"].lower()
            label=obj["label"]
            if not re.fullmatch("[0-9a-f]{64}",digest) or digest in ids or label not in (0,1): continue
            ids.add(digest)
            part=2 if "_test." in name else (1 if name[:10]>="2024-07-28" else 0)
            try: v=features(obj)
            except (TypeError,KeyError,ValueError,IndexError): continue
            if v is None: continue
            ratio=int(obj["detection_ratio"].split("/")[0])
            group=name[22:].split("_train")[0].split("_test")[0]
            fam=obj.get("family") or "unclassified"
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,60}",fam): fam="unclassified"
            samples.append(v); meta.append((digest,part,label,group,ratio,fam))
        labels.extend(meta)
        if samples: rows.append(np.asarray(samples,dtype=np.float32))
        if i%24==23: print("Feature tables",i+1,"rows",len(labels),flush=True)
    data=np.concatenate(rows)
    np.save(CACHE/"vectors.npy",data)
    (CACHE/"metadata.json").write_bytes(orjson.dumps(labels))
    print("Prepared",data.shape,collections.Counter((m[1],m[2]) for m in labels))

def serialize(model,threshold,filename):
    # Preorder nodes. -1 followed by leaf weight, or feature followed by cut and two children.
    trees=model.dump_model()["tree_info"]
    with open(filename,"wb") as out:
        out.write(struct.pack("<4sIId",b"VPE2",693,len(trees),float(threshold)))
        def node(t):
            if "leaf_value" in t:
                out.write(struct.pack("<id",-1,t["leaf_value"]))
                return
            assert t["decision_type"]=="<=" and t["missing_type"]=="None"
            out.write(struct.pack("<id",t["split_feature"],t["threshold"]))
            node(t["left_child"]);node(t["right_child"])
        for t in trees: node(t["tree_structure"])

def metrics(scores,y,threshold):
    p=scores>=threshold
    tp=int((p & (y==1)).sum()); fp=int((p & (y==0)).sum())
    tn=int((~p & (y==0)).sum()); fn=int((~p & (y==1)).sum())
    return dict(n=len(y),tp=tp,fp=fp,tn=tn,fn=fn,recall=round(tp/max(1,tp+fn),6),fpr=round(fp/max(1,fp+tn),6))

def train():
    data=np.load(CACHE/"vectors.npy",allow_pickle=False)
    meta=orjson.loads((CACHE/"metadata.json").read_bytes())
    part=np.array([m[1] for m in meta]); y=np.array([m[2] for m in meta])
    types=np.array([m[3] for m in meta]); train=part==0; valid=part==1; test=part==2
    params=dict(objective="binary",metric="binary_logloss",max_depth=8,num_leaves=45,
                learning_rate=.055, min_data_in_leaf=48,feature_fraction=.80,lambda_l2=2.0,
                num_threads=5,verbosity=-1,seed=310,deterministic=True,force_col_wise=True)
    print("Training",int(train.sum()),"validation",int(valid.sum()),"held-out",int(test.sum()),flush=True)
    tr=lgb.Dataset(data[train],label=y[train])
    va=lgb.Dataset(data[valid],label=y[valid],reference=tr)
    model=lgb.train(params,tr,num_boost_round=1050,valid_sets=[va],callbacks=[lgb.early_stopping(50,verbose=False),lgb.log_evaluation(100)])
    # Keep an intentionally conservative alert cut. Evaluate only after it has been frozen.
    preds=model.predict(data[valid],num_threads=5)
    val_neg=preds[y[valid]==0]
    threshold=max(.94,float(np.quantile(val_neg,.9995,method="higher")))
    serialize(model,threshold,CACHE/"risk.bin")
    scores=model.predict(data[test],num_threads=5)
    result=dict(train=int(train.sum()),validation=metrics(preds,y[valid],threshold),threshold=threshold,
                trees=model.num_trees(),test=metrics(scores,y[test],threshold),splits={})
    for key in sorted(set(types.tolist())):
        mask=types[test]==key
        result["splits"][key]=metrics(scores[mask],y[test][mask],threshold)
    print(result,flush=True)
    (CACHE/"metrics.json").write_text(json.dumps(result,indent=2,sort_keys=True))
    model.save_model(str(CACHE/"reference.txt"))
    expect=CACHE/"parity.bin"
    with expect.open("wb") as f:
        subset=data[test][::max(1,len(scores)//2000)]
        p=model.predict(subset,num_threads=5)
        for row,prob in zip(subset,p):
            f.write(row.astype("<f4").tobytes());f.write(struct.pack("<d",prob))

def database():
    out={}
    meta=orjson.loads((CACHE/"metadata.json").read_bytes())
    # Only training months and strong multi-vendor consensus. Never derive entries from test data.
    for digest,part,label,kind,count,family in meta:
        if part==0 and label==1 and count>=25:
            out[digest]=("EMBER2024",family)
    for line in (CACHE/"eset.tsv").read_text().splitlines():
        h,group=line.split("\t")
        out[h]=("ESET",group)
    for name in ["malicious","vulnerable"]:
        for h in (ROOT/"rules"/f"samples_{name}.sha256").read_text().splitlines():
            if h.strip(): out[h.strip().lower()]=("LOLDrivers",name)
    assert not any(h in out for h,p,y,kind,c,fam in meta if y==0)
    print("Database breakdown",collections.Counter((x[0],x[1] if x[0]=="LOLDrivers" else "") for x in out.values()))
    with (CACHE/"indicators.tsv").open("w",encoding="ascii",newline="\n") as f:
        for h,(source,campaign) in sorted(out.items()): f.write(h+"\t"+source+"\t"+campaign+"\n")
    print("Exact SHA-256 matches on held-out records",collections.Counter(y for h,p,y,k,c,f in meta if p==2 and h in out))

if __name__=="__main__":
    if "prepare" in sys.argv: prepare()
    if "train" in sys.argv: train()
    if "database" in sys.argv: database()
