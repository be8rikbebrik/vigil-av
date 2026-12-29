using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Vigil
{
    internal static class Storage
    {
        public static string Home=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"VigilAV");
        public static string FileAt(string name) { return Path.Combine(Home,name); }
        public static string Hex(byte[] value) { return BitConverter.ToString(value).Replace("-","").ToLowerInvariant(); }
        public static string Digest(byte[] bytes) { using(var sha=SHA256.Create()) return Hex(sha.ComputeHash(bytes)); }
        public static bool IsHash(string hex)
        {
            if(hex==null || hex.Length!=64) return false;
            foreach(char x in hex) if(!Uri.IsHexDigit(x)) return false;
            return true;
        }
        public static string Canonical(string path)
        {
            if(!Scanner.Local(path)) throw new IOException("Поддерживаются только файлы локального диска.");
            return Path.GetFullPath(path);
        }
        public static bool Within(string root,string path)
        {
            string dir=Path.GetFullPath(root).TrimEnd('\\')+"\\";
            string p=Path.GetFullPath(path);
            return p.StartsWith(dir,StringComparison.OrdinalIgnoreCase) || (p.TrimEnd('\\')+"\\").Equals(dir,StringComparison.OrdinalIgnoreCase);
        }
        public static void CheckAncestors(string path)
        {
            for(var p=Path.GetDirectoryName(Path.GetFullPath(path)); !string.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)
                    throw new IOException("Переход по ссылке запрещён.");
        }
        public static void Atomic(string dest,byte[] content,bool overwrite)
        {
            string dir=Path.GetDirectoryName(dest);
            Directory.CreateDirectory(dir);
            CheckAncestors(dest);
            string tmp=dest+"."+Guid.NewGuid().ToString("N")+".tmp";
            try {
                using(var fs=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                    fs.Write(content,0,content.Length);fs.Flush(true);
                }
                if(overwrite && File.Exists(dest)) {
                    if((File.GetAttributes(dest)&FileAttributes.ReparsePoint)!=0) throw new IOException("Ссылка вместо файла данных.");
                    RetryBusy(()=>{ File.Replace(tmp,dest,null);return true; });
                } else File.Move(tmp,dest);
            } finally { if(File.Exists(tmp)) File.Delete(tmp); }
        }
        // A concurrent ReplaceFile may briefly hold the old or the new file without sharing.
        static T RetryBusy<T>(Func<T> action)
        {
            for(int i=0;;i++)try {return action();}
            catch(IOException e){
                int code=e.HResult&65535;
                if(i==5 || (code!=32 && code!=33))throw;
                Thread.Sleep(10*(i+1));
            }
        }
        public static byte[] ReadBounded(string path,int bound)
        {
            return RetryBusy(()=>ReadOnce(path,bound));
        }
        static byte[] ReadOnce(string path,int bound)
        {
            using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete)) {
                if(f.Length>bound) throw new InvalidDataException("Слишком большой файл данных.");
                byte[] b=new byte[(int)f.Length];
                int pos=0;
                while(pos<b.Length){
                    int nr=f.Read(b,pos,b.Length-pos);
                    if(nr==0) throw new EndOfStreamException();
                    pos+=nr;
                }
                return b;
            }
        }
        public static byte[] Protect(byte[] bytes) { return ProtectedData.Protect(bytes,null,DataProtectionScope.CurrentUser); }
        public static byte[] Unprotect(byte[] bytes) { return ProtectedData.Unprotect(bytes,null,DataProtectionScope.CurrentUser); }
        public static T Read<T>(string name) where T:class
        {
            string path=FileAt(name);
            if(!File.Exists(path))return null;
            CheckAncestors(path);
            if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new IOException("Ссылка вместо файла данных.");
            var json=new System.Web.Script.Serialization.JavaScriptSerializer {MaxJsonLength=4194304};
            return json.Deserialize<T>(Encoding.UTF8.GetString(Unprotect(ReadBounded(path,4194304))));
        }
        public static void Write(string name,object value)
        {
            var json=new System.Web.Script.Serialization.JavaScriptSerializer {MaxJsonLength=4194304};
            Atomic(FileAt(name),Protect(Encoding.UTF8.GetBytes(json.Serialize(value))),true);
        }
    }

    internal sealed class Indicator
    {
        public string source,label;
        public bool Vulnerable { get {return source=="LOLDrivers" && label=="vulnerable";} }
    }

    // Only the pinned signer can supply production indicators, built-in YARA source and PE trees.
    internal sealed class Catalog
    {
        const int SignatureLength=384,Limit=48*1024*1024;
        const string Feed="https://raw.githubusercontent.com/be8rikbebrik/vigil-av/main/db/vigil.vdb";
        const string CacheFile="signatures.vdb";
        static readonly object gate=new object();
        static Catalog active;
        static string lastRoot;
        static long lastWrite;
        public long revision;
        public string checksum,source;
        public int vulnerable,known,ember,eset;
        public PeRisk risk;
        public readonly Dictionary<string,Indicator> entries=new Dictionary<string,Indicator>(StringComparer.OrdinalIgnoreCase);
        static string Resource(string name)
        {
            using(var sr=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream(name))) return sr.ReadToEnd().Trim();
        }
        public static long Minimum {get{return Int64.Parse(Resource("revision"),System.Globalization.CultureInfo.InvariantCulture);}}
        static byte[] Block(BinaryReader reader,int max)
        {
            int length=reader.ReadInt32();
            if(length<1 || length>max || length>reader.BaseStream.Length-reader.BaseStream.Position)
                throw new InvalidDataException("Повреждён раздел базы.");
            return reader.ReadBytes(length);
        }
        public static Catalog Verify(byte[] b){return VerifyPackage(b,false);}
        static Catalog VerifyPackage(byte[] b,bool allowObsolete)
        {
            int n=b.Length-SignatureLength;
            if(n<24 || b.Length>Limit) throw new InvalidDataException("Некорректный размер базы.");
            var sig=new byte[SignatureLength]; Buffer.BlockCopy(b,n,sig,0,SignatureLength);
            using(var sha=SHA256.Create())
            using(var key=new RSACryptoServiceProvider(new CspParameters(24){Flags=CspProviderFlags.CreateEphemeralKey})) {
                key.PersistKeyInCsp=false;
                key.FromXmlString(Resource("signer"));
                if(key.KeySize!=3072 || !key.VerifyHash(sha.ComputeHash(b,0,n),CryptoConfig.MapNameToOID("SHA256"),sig))
                    throw new InvalidDataException("Подпись базы Vigil недействительна.");
            }
            var cat=new Catalog();
            using(var reader=new BinaryReader(new MemoryStream(b,0,n,false))) {
                if(Encoding.ASCII.GetString(reader.ReadBytes(4))!="VDB3") throw new InvalidDataException("Неверная версия формата.");
                cat.revision=reader.ReadInt64();
                if(allowObsolete && cat.revision<Minimum)return null;
                if(cat.revision<Minimum) throw new InvalidDataException("База старее установленного приложения.");
                byte[] data=Block(reader,40*1024*1024);
                using(var text=new StreamReader(new MemoryStream(data),new UTF8Encoding(false,true))){
                    string line;
                    while((line=text.ReadLine())!=null) {
                        var cells=line.Split('\t');
                        if(cells.Length!=3 || !Storage.IsHash(cells[0]) || cells[2].Length>100 || cells[2].Length==0)
                            throw new InvalidDataException("Неверная запись индикатора.");
                        var item=new Indicator { source=cells[1],label=cells[2] };
                        switch(item.source) {
                            case "ESET": cat.eset++;break;
                            case "EMBER2024": cat.ember++;break;
                            case "LOLDrivers":
                                if(item.Vulnerable) cat.vulnerable++;
                                else if(item.label=="malicious") cat.known++;
                                else throw new InvalidDataException("Неизвестный тип драйвера.");
                                break;
                            default: throw new InvalidDataException("Неизвестный источник.");
                        }
                        cat.entries.Add(cells[0],item);
                    }
                }
                if(cat.entries.Count==0) throw new InvalidDataException("В базе нет записей.");
                cat.source=new UTF8Encoding(false,true).GetString(Block(reader,1024*1024));
                cat.risk=new PeRisk(Block(reader,6*1024*1024));
                if(reader.BaseStream.Position!=n) throw new InvalidDataException("Лишние данные в базе.");
            }
            cat.checksum=Storage.Digest(b);
            return cat;
        }
        const string AcceptedFile="catalog-floor.bin";
        sealed class Accepted
        {
            public long revision {get;set;}
            public string checksum {get;set;}
        }
        static void CheckFloor(Catalog candidate,long revision,string checksum)
        {
            if(candidate.revision<revision || (candidate.revision==revision && candidate.checksum!=checksum))
                throw new InvalidDataException("Откат или конфликт версии базы.");
        }
        static void CheckHistory(Catalog candidate,string root)
        {
            var floor=Storage.Read<Accepted>(AcceptedFile);
            if(floor!=null)CheckFloor(candidate,floor.revision,floor.checksum);
            if(active!=null && lastRoot==root)CheckFloor(candidate,active.revision,active.checksum);
        }
        static Catalog Packaged()
        {
            return Verify(Storage.ReadBounded(Path.Combine(Detection.DirectoryPath,"vigil.vdb"),Limit));
        }
        public static Catalog Current()
        {
            lock(gate){
                string cache=Storage.FileAt(CacheFile);
                var stamp=File.Exists(cache)?File.GetLastWriteTimeUtc(cache).Ticks:0;
                string root=Detection.DirectoryPath+"|"+cache;
                if(active!=null && lastRoot==root && lastWrite==stamp) return active;
                var packaged=Packaged();
                if(stamp>0){
                    var newer=VerifyPackage(Storage.ReadBounded(cache,Limit),true);
                    if(newer!=null && newer.revision>=packaged.revision){
                        CheckFloor(newer,packaged.revision,packaged.checksum);
                        packaged=newer;
                    }
                }
                CheckHistory(packaged,root);
                active=packaged;lastWrite=stamp;lastRoot=root;
                return active;
            }
        }
        public static byte[] ActivePackage()
        {
            lock(gate){
                var cat=Current();
                foreach(string file in new[]{Storage.FileAt(CacheFile),Path.Combine(Detection.DirectoryPath,"vigil.vdb")}){
                    if(!File.Exists(file))continue;
                    byte[] data=Storage.ReadBounded(file,Limit);
                    if(Storage.Digest(data)==cat.checksum)return data;
                }
                throw new IOException("Активная база изменилась во время подготовки.");
            }
        }
        internal static bool Install(byte[] bytes)
        {
            var next=Verify(bytes);
            using(var probe=new Yara(null,next.source)) {}
            lock(gate) {
                Directory.CreateDirectory(Storage.Home);
                using(var lease=File.Open(Storage.FileAt("database.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None)){
                    string cache=Storage.FileAt(CacheFile);
                    CheckHistory(next,Detection.DirectoryPath+"|"+cache);
                    var bundled=Packaged();
                    CheckFloor(next,bundled.revision,bundled.checksum);
                    Catalog current=null;
                    bool corrupt=false;
                    if(File.Exists(cache))try{current=VerifyPackage(Storage.ReadBounded(cache,Limit),true);}
                    catch(InvalidDataException){corrupt=true;}
                    if(current!=null)CheckFloor(next,current.revision,current.checksum);
                    if(!corrupt && (next.checksum==bundled.checksum || (current!=null && next.checksum==current.checksum)))
                        return false;
                    Storage.Atomic(cache,bytes,true);
                    Storage.Write(AcceptedFile,new Accepted{revision=next.revision,checksum=next.checksum});
                    active=null;
                    Current();
                    return true;
                }
            }
        }
        public static bool Update()
        {
            var req=(HttpWebRequest)WebRequest.Create(Feed);
            req.AllowAutoRedirect=false; req.Timeout=30000; req.ReadWriteTimeout=20000;
            req.UseDefaultCredentials=false;
            req.UserAgent="Vigil-DB/0.3";
            using(var res=(HttpWebResponse)req.GetResponse()) {
                if(res.StatusCode!=HttpStatusCode.OK || res.ContentLength>Limit) throw new IOException("Не удалось получить базу.");
                using(var input=res.GetResponseStream()) using(var ms=new MemoryStream()) {
                    byte[] buf=new byte[65536];int n;
                    while((n=input.Read(buf,0,buf.Length))>0) {
                        if(ms.Length+n>Limit) throw new InvalidDataException("Превышен размер пакета обновления.");
                        ms.Write(buf,0,n);
                    }
                    return Install(ms.ToArray());
                }
            }
        }
    }
}
