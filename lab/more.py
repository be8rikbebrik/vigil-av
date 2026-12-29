"""Expand only the historical training/validation months. No test-month labels enter training."""
from fetch_features import ROOT, CACHE, URL, SIZES, get, members, cf
from pathlib import Path
import hashlib, struct, zlib, orjson

def fetch(entry):
    stem,name,off,n=entry
    extra={"Win32_train":6,"Win64_train":4,"Dot_Net_train":8}[stem]*1024**2
    path=CACHE/"more"/(name+".more")
    if not path.exists():path.write_bytes(get(URL+stem+".zip",off+n,extra))
    block=path.read_bytes()
    if len(block)!=extra: raise ValueError(name)
    return hashlib.sha256(block).hexdigest()+"  "+path.name

def additional(prefix,extra):
    d=zlib.decompressobj(-15)
    data=d.decompress(prefix,96*1024*1024)
    if d.unconsumed_tail:raise ValueError("Excessive feature expansion")
    tail=data.rsplit(b"\n",1)[-1]
    more=d.decompress(extra,128*1024*1024)
    if d.unconsumed_tail:raise ValueError("Excessive feature expansion")
    return (tail+more).splitlines()[:-1]

def main():
    (CACHE/"more").mkdir(exist_ok=True,parents=True)
    records=[]
    with cf.ThreadPoolExecutor(4) as pool:
        tasks=[x for key in SIZES if key.endswith("_train") for x in members(key)]
        for i,row in enumerate(pool.map(fetch,tasks)):
            records.append(row)
            if i%20==19:print(i+1,flush=True)
    if len(records)!=156: raise ValueError("Expected 156 training and validation weeks")
    actual="\n".join(sorted(records))+"\n"
    manifest=ROOT/"lab"/"training-extension.sha256"
    if manifest.exists() and manifest.read_text()!=actual:raise ValueError("Unexpected feature snapshot")
    manifest.write_text(actual,encoding="ascii",newline="\n")
    print("verified",len(records),"extensions",flush=True)
if __name__=="__main__":main()
