"""Download pinned NuGet control packages as data. Never install or execute them."""
from fetch_features import ROOT, CACHE, get, hashlib, re, cf

def fetch(row):
    expected,name,version=row.split()
    if not re.fullmatch(r"[a-z0-9._-]+",name) or not re.fullmatch(r"[0-9.]+",version):
        raise ValueError("Invalid NuGet ID")
    filename=name+"."+version+".nupkg"
    dest=CACHE/"controls"/filename
    data=dest.read_bytes() if dest.exists() else get("https://api.nuget.org/v3-flatcontainer/"+name+"/"+version+"/"+filename,n=32*1024**2)
    if hashlib.sha256(data).hexdigest()!=expected:raise ValueError("Package checksum mismatch: "+filename)
    if not dest.exists():dest.write_bytes(data)
    return 1

if __name__=="__main__":
    (CACHE/"controls").mkdir(exist_ok=True,parents=True)
    records=(ROOT/"lab"/"nuget.sha256").read_text().splitlines()
    with cf.ThreadPoolExecutor(4) as pool:
        print(sum(pool.map(fetch,records)),"pinned NuGet control packages")
