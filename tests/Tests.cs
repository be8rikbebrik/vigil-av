using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Vigil;

static class Tests
{
    static int passes;
    static void Check(bool ok,string title)
    {
        if (!ok) throw new Exception("FAIL: "+title);
        Console.WriteLine("OK  "+title);
        passes++;
    }
    static Report Scan(string path) { return Scanner.Run(new[]{path},"file",CancellationToken.None,delegate{}); }
    static byte[] Zip(string name,byte[] bytes)
    {
        using (var buffer=new MemoryStream()) {
            using (var zip=new ZipArchive(buffer,ZipArchiveMode.Create,true))
            using (var entry=zip.CreateEntry(name).Open()) entry.Write(bytes,0,bytes.Length);
            return buffer.ToArray();
        }
    }
    static int Main(string[] args)
    {
        string temp=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),"VigilTest-"+Guid.NewGuid().ToString("N"))).FullName;
        try {
            Storage.Home=Path.Combine(temp,"profile");
            string root=Directory.CreateDirectory(Path.Combine(temp,"rules")).FullName;
            foreach(string src in Directory.GetFiles(args[0])) File.Copy(src,Path.Combine(root,Path.GetFileName(src)));
            Detection.DirectoryPath=root;
            string sample=Path.Combine(temp,"пример.txt");
            File.WriteAllText(sample,"Independent harmless data 42");
            var r=Scan(sample);
            Console.WriteLine("rules={0} hashes={1} scanned={2} note={3}",r.rules,r.hashes,r.scanned,r.note);
            foreach(var item in r.details) Console.WriteLine("{0}: {1}",item.level,item.reason);
            Check(r.scanned==1 && r.rules>=7 && r.hashes>=2200 && r.hash!=null && r.details.Count==0,"Local rules and hash index");
            Check(r.state=="ok" && r.known>0 && r.vulnerable>0 && r.custom==0,"Local provider ready with no custom entries");
            Check(!typeof(Scanner).Assembly.GetReferencedAssemblies().Any(a=>a.Name=="System.Management"),"No WMI dependency");
            Check(Scan(root).warnings==0,"Rules do not match their source");
            Check(Scanner.NameRisk("summary.PDF.ExE")!=null && Scanner.NameRisk("photo.jpg")==null,"Disguised file names");
            Check(Scanner.NameRisk("abc\u202efoo.txt")!=null,"Unicode direction controls");
            Check(!Scanner.Local(@"\\server\share\file") && !Scanner.Local(@"C:\doc.txt:alt"),"Network and alternate streams rejected");
            string local=Path.Combine(root,"local.sha256");
            File.WriteAllText(local,r.hash.ToUpperInvariant());
            var custom=Scan(sample);
            Check(custom.threats==1 && custom.custom==1 && custom.details.Single().source=="local.sha256" && custom.details[0].digest==r.hash,"Attributed custom indicator match on harmless text");
            File.WriteAllText(local,"invalid");
            Check(Scan(sample).state=="error","Malformed indicator fails closed");
            File.Delete(local);
            string broken=Path.Combine(root,"bad.yar");
            File.WriteAllText(broken,"rule unfinished {");
            Check(Scan(sample).state=="error","Broken rules are reported");
            File.Delete(broken);
            string file=Path.Combine(temp,"test.zip");
            var plain=Encoding.UTF8.GetBytes("Your files "+ "have been encrypted. Bitcoin. Test only. Decryptor.");
            File.WriteAllText(file,"A document about bitcoin and a software decryptor.");
            Check(Scan(file).state=="ok","Isolated keywords are not sufficient for a ransom warning");
            File.WriteAllText(file,"Ordinary text, your files "+"have been encrypted.");
            Check(Scan(file).state=="ok","A single quoted sentence does not trigger a ransom warning");
            File.WriteAllBytes(file,Zip("inner.zip",Zip("test.txt",plain)));
            var arc=Scan(file);
            Check(arc.scanned==3 && arc.members==2 && arc.warnings==1 && arc.details[0].reason.Contains("Ransom"),"YARA-X heuristic inside nested ZIP");
            File.WriteAllBytes(file,Zip("../outside.txt",plain));
            Check(Scan(file).warnings>=2 && !File.Exists(Path.Combine(temp,"outside.txt")),"Archive traversal warning without extraction");
            var damaged=Zip("one.txt",plain);
            for (int i=0;i<damaged.Length-22;i++) {
                if(BitConverter.ToUInt32(damaged,i)==0x02014b50) { damaged[i+16]^=1; break; }
            }
            File.WriteAllBytes(file,damaged);
            Check(Scan(file).skipped==1,"Invalid ZIP checksum");
            File.WriteAllBytes(file,Zip("huge.txt",new byte[2000000]));
            Check(Scan(file).skipped==1,"Compression ratio limit");
            File.WriteAllBytes(file,Zip("a",Zip("b",Zip("c",Zip("d",plain)))));
            Check(Scan(file).skipped==1,"Archive depth limit");
            File.WriteAllBytes(file,new byte[]{80,75,3,4,0,0});
            Check(Scan(file).skipped==1,"Broken archive");
            using (var fs=new FileStream(file,FileMode.Create)) fs.SetLength(Scanner.Limit+1L);
            var large=Scan(file);
            Check(large.skipped==1 && large.hashOnly==1 && large.scanned==0 && large.state=="partial","Partial coverage for large files");
            using(var sha=SHA256.Create()) using(var fs=File.OpenRead(file))
                Check(large.hash==BitConverter.ToString(sha.ComputeHash(fs)).Replace("-","").ToLowerInvariant(),"Streaming SHA-256 covers whole large file");
            File.WriteAllText(local,large.hash);
            Check(Scan(file).threats==1,"Large file indicator match");
            File.Delete(local);
            File.WriteAllBytes(file,new byte[0]);
            Check(Scan(file).empty==1 && Scan(file).state!="ok","Empty content is not called clean");
            Check(Scan(temp).scanned>=5,"Recursive scan");
            Check(Scanner.Run(new[]{temp},"file",new CancellationToken(true),delegate{}).state=="cancel","Cancellation");
            var report=new Report();
            Scanner.ReadError(sample,225,report);
            Scanner.ReadError(sample,226,report);
            Check(report.threats==0 && report.skipped==2 && report.details.All(f=>f.source=="io"),"System read blocks do not become local detections");
            var db=Catalog.Current();
            var review=new Report();
            var vulnerable=db.entries.First(x=>x.Value.Vulnerable);
            Detection.MatchKnown(db,review,vulnerable.Key,sample);
            Check(review.threats==0 && review.warnings==1 && review.details[0].source=="LOLDrivers/vulnerable","Vulnerable driver list gives a warning only");
            var known=new Report();
            var bad=db.entries.First(x=>x.Value.source=="LOLDrivers" && !x.Value.Vulnerable);
            Detection.MatchKnown(db,known,bad.Key,sample);
            Check(known.threats==1 && known.details.Any(x=>x.source=="LOLDrivers/malicious" && x.digest==bad.Key),"Malicious driver finding cites its indicator");
            Check(db.entries.Count>=70000 && db.risk.TreeCount>100 && db.eset>5000 && db.ember>50000,"Signed local catalog is populated");
            var package=File.ReadAllBytes(Path.Combine(root,"vigil.vdb"));
            Check(!Catalog.Install(package),"Same revision is idempotent");
            package[100]^=1;
            bool rejected=false;
            try { Catalog.Install(package); } catch(InvalidDataException) { rejected=true; }
            Check(rejected && Catalog.Current().checksum==db.checksum,"Modified update rejected without replacing the active catalog");
            string cacheFile=Storage.FileAt("signatures.vdb");
            Storage.Atomic(cacheFile,package,false);
            rejected=false;
            try{Catalog.Current();}catch(InvalidDataException){rejected=true;}
            Check(rejected,"Corrupt cached update reported without silent downgrade");
            package[100]^=1;
            Check(Catalog.Install(package) && Catalog.Current().checksum==db.checksum,"Verified package repairs a damaged cache");
            Storage.Write("catalog-floor.bin",new { revision=db.revision+1,checksum=new string('a',64)});
            rejected=false;
            try{Catalog.Install(package);}catch(InvalidDataException){rejected=true;}
            Check(rejected,"A trusted but earlier package cannot replace an accepted newer revision");
            Storage.Write("catalog-floor.bin",new { revision=db.revision,checksum=db.checksum});
            var binary=Scan(typeof(Tests).Assembly.Location);
            Check(binary.peCount==1 && binary.score.HasValue && binary.threshold>0,"Runtime PE model");
            Check(binary.publisher!=null && binary.publisher.status!="valid" && binary.publisher.name==null,"Unsigned file never acquires an attributed signer");
            var signed=Path.Combine(System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory(),"csc.exe");
            var publisher=Scan(signed).publisher;
            Check(publisher!=null && publisher.status=="valid" && Storage.IsHash(publisher.certificate) &&
                publisher.name!=null && publisher.historyAvailable,"WinVerifyTrust binds publisher history to the verified signer");
            var seen=Scan(signed).publisher;
            Check(seen.files==publisher.files && seen.certificate==publisher.certificate,"Repeated scans do not inflate local reputation");
            var ledger=Storage.FileAt("publishers.bin");
            Check(!Encoding.UTF8.GetString(File.ReadAllBytes(ledger)).Contains(publisher.certificate),"Publisher history encrypted for the current Windows profile");
            var brokenPe=new byte[512]; brokenPe[0]=77; brokenPe[1]=90;
            Array.Copy(BitConverter.GetBytes(int.MaxValue),0,brokenPe,60,4);
            Check(PeFeatures.Read(brokenPe,512,CancellationToken.None)==null,"Out-of-bounds PE header rejected");
            report.Add(sample,"threat","test");
            for(int i=0;i<200;i++) report.Add(sample,"skip","test");
            report.Add(sample,"threat","test");
            Check(report.details.Count==100 && report.details.Count(x=>x.level=="threat")==2,"Findings retained in bounded report");
            var log=Path.Combine(temp,"log.dat");
            Journal.Save(log,new System.Collections.Generic.List<Report>{r});
            Check(Journal.Load(log).First().hash==r.hash && !Encoding.UTF8.GetString(File.ReadAllBytes(log)).Contains(r.hash),"DPAPI history roundtrip");
            VaultTests.Run(temp,Check);
            GuardTests.Run(temp,root,Check);
            File.WriteAllBytes(file,Zip("inner.zip",Zip("test.txt",plain)));
            Integration.Run(temp,file,Check);
            Console.WriteLine("{0} passed",passes);
            return 0;
        } catch(Exception e) { Console.Error.WriteLine(e); return 1; }
        finally {
            if(Path.GetDirectoryName(temp).Equals(Path.GetTempPath().TrimEnd('\\'),StringComparison.OrdinalIgnoreCase) &&
               Path.GetFileName(temp).StartsWith("VigilTest-")) Directory.Delete(temp,true);
        }
    }
}
