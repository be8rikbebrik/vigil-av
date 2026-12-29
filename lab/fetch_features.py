"""Fetch only text indicators and compressed prefixes of weekly EMBER feature tables.
No executable corpus, API keys, or third-party models are used.
"""
from pathlib import Path
import concurrent.futures as cf
import hashlib, json, os, re, struct, subprocess, sys, time, urllib.parse, zlib

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".build" / "lab"
ESET = "b32ec0c4fba9c45421d72749fe09ae8b703d318f"
EMBER = "3d23efef7c0f0b702c5024400cfff4c3744a3832"
URL = "https://huggingface.co/datasets/joyce8/EMBER2024/resolve/" + EMBER + "/"
LIMITS = {"Win32": 6, "Win64": 4, "Dot_Net": 3}
SIZES = {"Win32_train":12321281336, "Win32_test":2593425203, "Win64_train":5853142901,
         "Win64_test":1176459716, "Dot_Net_train":937108923, "Dot_Net_test":220481493}

def get(url, start=None, n=2**20):
    args = ["curl", "--silent", "--show-error", "--fail", "--location", "--proto", "=https",
            "--connect-timeout","12","--max-time","90","--retry","3","--max-filesize",str(n)]
    if start is not None:
        args += ["--range", f"{start}-{start+n-1}"]
    data = subprocess.run(args + [url],check=True,capture_output=True).stdout
    if start is not None and len(data)!=n:
        raise ValueError(f"short range {start} {len(data)} / {n}")
    return data

def eset():
    out = CACHE / "eset"
    out.mkdir(exist_ok=True,parents=True)
    tree=json.loads(get(f"https://api.github.com/repos/eset/malware-ioc/git/trees/{ESET}?recursive=1"))
    assert not tree["truncated"] and tree["sha"]==ESET
    items=[x for x in tree["tree"] if x["path"].endswith("/samples.sha256") or x["path"]=="LICENSE"]
    def fetch(item):
        path=item["path"]
        if not re.fullmatch(r"[a-zA-Z0-9_./ -]+",path) or ".." in path or path.startswith("/"):
            raise ValueError(path)
        key=out/item["sha"]
        if not key.exists():
            b=get(f"https://raw.githubusercontent.com/eset/malware-ioc/{ESET}/"+urllib.parse.quote(path))
            key.write_bytes(b)
        b=key.read_bytes()
        if len(b)!=item["size"] or hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()!=item["sha"]:
            raise ValueError("Invalid source blob: "+path)
        if path=="LICENSE":
            (ROOT / "docs" / "ESET-LICENSE.txt").write_bytes(b)
            return []
        rows=[]
        for l in b.decode("utf-8-sig").splitlines():
            if not l.strip() or l.lstrip().startswith("#"): continue
            digest=l.split()[0].lower()
            if not re.fullmatch("[0-9a-f]{64}",digest):
                print("Excluded malformed record:",path,flush=True)
                continue
            rows.append((digest,path.rsplit("/",1)[0]))
        return rows
    with cf.ThreadPoolExecutor(4) as pool:
        rows=[row for block in pool.map(fetch,items) for row in block]
    assert len(rows)>5000
    (CACHE / "eset.tsv").write_text("".join(h+"\t"+k+"\n" for h,k in sorted(rows)),encoding="utf-8")
    print("ESET",len(items)-1,len(rows),len(set(h for h,k in rows)),flush=True)

def members(stem):
    # Read a bounded tail, not the multi-gigabyte ZIP. Offsets can be ZIP64.
    total=SIZES[stem]
    base=total-65536
    tail=get(URL+stem+".zip",base,65536)
    pos=tail.find(b"PK\x01\x02")
    found=[]
    while pos>=0 and tail[pos:pos+4]==b"PK\x01\x02":
        method,=struct.unpack_from("<H",tail,pos+10)
        sz,raw,ln,extra,comment=struct.unpack_from("<IIHHH",tail,pos+20)
        off,=struct.unpack_from("<I",tail,pos+42)
        name=tail[pos+46:pos+46+ln].decode()
        extras=tail[pos+46+ln:pos+46+ln+extra]
        while extras:
            tag,n=struct.unpack_from("<HH",extras,0)
            if tag==1 and off==0xffffffff:
                off,=struct.unpack_from("<Q",extras,4+8*(int(raw==0xffffffff)+int(sz==0xffffffff)))
            extras=extras[4+n:]
        if not re.fullmatch(r"\d{4}-\d\d-\d\d_\d{4}-\d\d-\d\d_"+stem+r"\.jsonl",name) or method!=8:
            raise ValueError("Unexpected feature member "+name)
        found.append((stem,name,off,min(sz,LIMITS[stem.rsplit('_',1)[0]]*1024**2)))
        pos+=46+ln+extra+comment
    if len(found)!=(52 if stem.endswith("train") else 12):
        raise ValueError((stem,len(found)))
    return sorted(found)

def lines(block):
    dec=zlib.decompressobj(-15)
    data=dec.decompress(block,96*1024*1024)
    if dec.unconsumed_tail:
        raise ValueError("Excessive feature expansion")
    return data.splitlines()[:-1]

def chunk(entry):
    stem,name,off,n=entry
    rel=name+".prefix"
    f=CACHE/"ember"/rel
    if not f.exists():
        data=get(URL+stem+".zip",off,n)
        a,b=struct.unpack_from("<HH",data,26)
        if data[:4]!=b"PK\x03\x04" or data[30:30+a].decode()!=name:
            raise ValueError("Incorrect archive offset: "+name)
        data=data[30+a+b:]
        if not lines(data)[0].startswith(b"{"): raise ValueError(name)
        f.write_bytes(data)
    data=f.read_bytes()
    return f"{hashlib.sha256(data).hexdigest()}  {rel}"

def ember():
    (CACHE / "ember").mkdir(exist_ok=True,parents=True)
    with cf.ThreadPoolExecutor(3) as pool:
        entries=[x for group in pool.map(members,SIZES) for x in group]
        print(len(entries),"weekly JSONL prefixes",flush=True)
        hashes=[]
        for i,line in enumerate(pool.map(chunk,entries)):
            hashes.append(line)
            if i%16==15: print(f"{i+1}/{len(entries)}",flush=True)
    actual="\n".join(sorted(hashes))+"\n"
    manifest=ROOT/"lab"/"feature-prefixes.sha256"
    if manifest.exists() and manifest.read_text()!=actual: raise ValueError("Feature checksum mismatch")
    manifest.write_text(actual,encoding="ascii",newline="\n")

if __name__=="__main__":
    if "eset" in sys.argv: eset()
    if "ember" in sys.argv: ember()
