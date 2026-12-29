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
            string root=Directory.CreateDirectory(Path.Combine(temp,"rules")).FullName;
            foreach(string src in Directory.GetFiles(args[0])) File.Copy(src,Path.Combine(root,Path.GetFileName(src)));
            Detection.DirectoryPath=root;
            string sample=Path.Combine(temp,"пример.txt");
            File.WriteAllText(sample,"Independent harmless data 42");
            var r=Scan(sample);
            Console.WriteLine("rules={0} hashes={1} scanned={2} AMSI={3} note={4}",r.rules,r.hashes,r.scanned,r.amsi,r.note);
            foreach(var item in r.details) Console.WriteLine("{0}: {1}",item.level,item.reason);
            Check(r.scanned==1 && r.rules>=7 && r.hashes>=2200 && r.hash!=null && r.details.Count==0,"Local rules and hash index");
            Console.WriteLine("AMSI available: "+r.amsi);
            Check(Scan(root).warnings==0,"Rules do not match their source");
            Check(Scanner.NameRisk("summary.PDF.ExE")!=null && Scanner.NameRisk("photo.jpg")==null,"Disguised file names");
            Check(Scanner.NameRisk("abc\u202efoo.txt")!=null,"Unicode direction controls");
            Check(!Scanner.Local(@"\\server\share\file") && !Scanner.Local(@"C:\doc.txt:alt"),"Network and alternate streams rejected");
            string local=Path.Combine(root,"local.sha256");
            File.WriteAllText(local,r.hash.ToUpperInvariant());
            Check(Scan(sample).threats==1,"Exact custom indicator match on harmless text");
            File.WriteAllText(local,"invalid");
            Check(Scan(sample).state=="error","Malformed indicator fails closed");
            File.Delete(local);
            string broken=Path.Combine(root,"bad.yar");
            File.WriteAllText(broken,"rule unfinished {");
            Check(Scan(sample).state=="error","Broken rules are reported");
            File.Delete(broken);
            string file=Path.Combine(temp,"test.zip");
            var plain=Encoding.UTF8.GetBytes("Your files "+ "have been encrypted. Bitcoin. Test only. Decryptor.");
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
            Check(Scan(file).skipped==1,"File size limit");
            File.WriteAllBytes(file,new byte[0]);
            Check(Scan(file).empty==1 && Scan(file).state!="ok","Empty content is not called clean");
            Check(Scan(temp).scanned>=5,"Recursive scan");
            Check(Scanner.Run(new[]{temp},"file",new CancellationToken(true),delegate{}).state=="cancel","Cancellation");
            var report=new Report();
            Scanner.Interpret(32767,sample,report);
            Scanner.Interpret(16384,sample,report);
            Scanner.Interpret(32768,sample,report);
            Check(report.threats==1 && report.warnings==1,"Separate AMSI policy and threat results");
            for(int i=0;i<200;i++) report.Add(sample,"skip","test");
            report.Add(sample,"threat","test");
            Check(report.details.Count==100 && report.details.Count(x=>x.level=="threat")==2,"Findings retained in bounded report");
            var log=Path.Combine(temp,"log.dat");
            Journal.Save(log,new System.Collections.Generic.List<Report>{r});
            Check(Journal.Load(log).First().hash==r.hash && !Encoding.UTF8.GetString(File.ReadAllBytes(log)).Contains(r.hash),"DPAPI history roundtrip");
            string watch=Directory.CreateDirectory(Path.Combine(temp,"inbox")).FullName;
            using (var done=new ManualResetEventSlim())
            using (var w=new DownloadMonitor(watch,res=>{if(res.scanned==1) done.Set();},delegate{})) {
                File.WriteAllText(Path.Combine(watch,"input.part"),"just a test");
                File.Move(Path.Combine(watch,"input.part"),Path.Combine(watch,"input.txt"));
                Check(done.Wait(15000),"Download completion event");
            }
            Console.WriteLine("{0} passed",passes);
            return 0;
        } catch(Exception e) { Console.Error.WriteLine(e); return 1; }
        finally {
            if(Path.GetDirectoryName(temp).Equals(Path.GetTempPath().TrimEnd('\\'),StringComparison.OrdinalIgnoreCase) &&
               Path.GetFileName(temp).StartsWith("VigilTest-")) Directory.Delete(temp,true);
        }
    }
}
