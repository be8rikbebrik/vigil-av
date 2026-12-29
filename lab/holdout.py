"""Follow-up evaluation on disjoint data after freezing the model.
Input is compressed feature metadata only. Never fetch any executables.
"""
import collections, hashlib, json, struct
import numpy as np
import lightgbm as lgb
from fetch_features import ROOT, CACHE, URL, SIZES, get, members, lines, cf
from train import features, metrics, orjson
MODEL=CACHE/'wide'

def fetch(entry):
    stem,name,off,n=entry
    size=3*1024*1024
    extra=CACHE/"followup"/(name+".append")
    if not extra.exists(): extra.write_bytes(get(URL+stem+".zip",off+n,size))
    ext=extra.read_bytes()
    prefix=(CACHE/"ember"/(name+".prefix")).read_bytes()
    skipped=len(lines(prefix))
    first=lines(prefix+ext)
    last=CACHE/"followup"/(name+".blind")
    if not last.exists(): last.write_bytes(get(URL+stem+".zip",off+n+size,size))
    more=last.read_bytes()
    middle=lines(prefix+ext+more)
    final=CACHE/"followup"/(name+".final")
    if not final.exists():final.write_bytes(get(URL+stem+".zip",off+n+2*size,size))
    data=final.read_bytes()
    return (name,hashlib.sha256(ext).hexdigest(),middle[skipped+1:],
            hashlib.sha256(more).hexdigest(),hashlib.sha256(data).hexdigest(),
            lines(prefix+ext+more+data)[len(middle)+1:])

def main():
    (CACHE/"followup").mkdir(exist_ok=True)
    metadata=orjson.loads((MODEL/"metadata.json").read_bytes())
    known=set(m[0] for m in metadata)
    indicators=set(s[:64] for s in (MODEL/"indicators.tsv").read_text().splitlines())
    modelsig=hashlib.sha256((MODEL/"risk.bin").read_bytes()).hexdigest()
    stats=json.loads((MODEL/"metrics.json").read_text())
    model=lgb.Booster(model_file=str(MODEL/"reference.txt"))
    hold=[]; labels=[]; manifest=[]; final=[]; prior=[]; sealed=[]; matches=collections.Counter(); cohorts=[]
    with cf.ThreadPoolExecutor(3) as pool:
        entries=[x for key in SIZES if key.endswith("_test") for x in members(key)]
        for name,checksum,earlier,finalsha,sealsum,rows in pool.map(fetch,entries):
            manifest.append(checksum+"  "+name+".append")
            final.append(finalsha+"  "+name+".blind")
            sealed.append(sealsum+"  "+name+".final")
            for line in earlier: known.add(orjson.loads(line)["sha256"].lower())
            prior.append(rows)
    for rows in prior:
        for line in rows:
            obj=orjson.loads(line)
            sha=obj["sha256"].lower()
            if sha in known or obj["label"] not in (0,1): continue
            try: v=features(obj)
            except (TypeError,KeyError,ValueError,IndexError): continue
            if v is None: continue
            known.add(sha)
            if sha in indicators: matches[obj["label"]]+=1
            hold.append(v); labels.append(obj["label"])
            cohorts.append("native PE" if not v[50] else ("managed libraries" if v[9] else "managed applications"))
    actual="\n".join(sorted(manifest))+"\n"
    path=ROOT/"lab"/"holdout-prefixes.sha256"
    if path.exists() and path.read_text()!=actual: raise ValueError("Follow-up checksum mismatch")
    path.write_text(actual,encoding="ascii",newline="\n")
    target=ROOT/"lab"/"blind-prefixes.sha256"
    actual="\n".join(sorted(final))+"\n"
    if target.exists() and target.read_text()!=actual: raise ValueError("Final checksum mismatch")
    target.write_text(actual,encoding="ascii",newline="\n")
    target=ROOT/"lab"/"final-prefixes.sha256"
    actual="\n".join(sorted(sealed))+"\n"
    if target.exists() and target.read_text()!=actual:raise ValueError("Frozen snapshot mismatch")
    target.write_text(actual,encoding="ascii",newline="\n")
    x=np.asarray(hold,dtype=np.float32); y=np.asarray(labels,dtype=np.uint8)
    scores=model.predict(x,num_threads=5)
    result=metrics(scores,y,stats["threshold"])
    out=dict(development=stats,final_test=result,model_sha256=modelsig,
             exact_matches_final={"malicious":matches[1],"benign":matches[0]})
    out["breakdown"]={}
    for group in sorted(set(cohorts)):
        mask=np.asarray(cohorts)==group
        out["breakdown"][group]=metrics(scores[mask],y[mask],stats["threshold"])
    with open(MODEL/"followup.bin","wb") as file:
        for i,row in enumerate(x):
            file.write(row.astype("<f4").tobytes());file.write(struct.pack("<dB",scores[i],y[i]))
    print(out)
    (MODEL/"final-eval.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")

if __name__=="__main__": main()
