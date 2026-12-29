"""Append more labeled training and validation rows while keeping the comparison set fixed."""
import hashlib, re, sys, collections
import numpy as np
from more import additional
from train import features, orjson
from fetch_features import ROOT, CACHE
import train

def prepare():
    out=CACHE/"wide"
    out.mkdir(exist_ok=True)
    records=orjson.loads((CACHE/"metadata.json").read_bytes())
    known=set(r[0] for r in records)
    base=np.load(CACHE/"vectors.npy",mmap_mode="r")
    manifest=(ROOT/"lab"/"training-extension.sha256").read_text().splitlines()
    prefixes={name:sha for sha,name in (r.split() for r in (ROOT/"lab"/"feature-prefixes.sha256").read_text().splitlines())}
    if len(manifest)!=156: raise ValueError("Incomplete manifest")
    groups=[]
    for i,entry in enumerate(sorted(manifest,key=lambda r:r.split()[1])):
        expected,name=entry.split()
        if not re.fullmatch(r"[a-zA-Z0-9._-]+_train\.jsonl\.more",name):raise ValueError(name)
        prefixname=name[:-5]+".prefix"
        first=(CACHE/"ember"/prefixname).read_bytes()
        block=(CACHE/"more"/name).read_bytes()
        if hashlib.sha256(block).hexdigest()!=expected or hashlib.sha256(first).hexdigest()!=prefixes[prefixname]:
            raise ValueError("Changed input for "+name)
        part=int(name[:10]>="2024-07-28")
        filetype=name[22:].split("_train")[0]
        rows=[]
        for line in additional(first,block):
            obj=orjson.loads(line)
            digest=obj["sha256"].lower()
            label=obj["label"]
            if not re.fullmatch("[0-9a-f]{64}",digest) or digest in known or label not in (0,1):continue
            known.add(digest)
            try: v=features(obj)
            except (TypeError,KeyError,ValueError,IndexError):continue
            if v is None:continue
            ratio=int(obj["detection_ratio"].split("/")[0])
            family=obj.get("family") or "unclassified"
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,60}",family):family="unclassified"
            rows.append(v);records.append((digest,part,label,filetype,ratio,family))
        if rows:groups.append(np.asarray(rows,dtype=np.float32))
        if i%20==19:print(i+1,len(records),flush=True)
    values=np.concatenate([base]+groups)
    assert len(records)==len(values) and len({r[0] for r in records})==len(values)
    np.save(out/"vectors.npy",values)
    (out/"metadata.json").write_bytes(orjson.dumps(records))
    (out/"eset.tsv").write_bytes((CACHE/"eset.tsv").read_bytes())
    print(values.shape,collections.Counter((r[1],r[2]) for r in records),flush=True)

if __name__=="__main__":
    if "prepare" in sys.argv:prepare()
    train.CACHE=CACHE/"wide"
    if "train" in sys.argv:train.train()
    if "database" in sys.argv:train.database()
