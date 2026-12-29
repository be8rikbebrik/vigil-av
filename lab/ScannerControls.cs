// Read-only regression controls for the shipping signed database and C# parser.
// No user paths, file hashes or input bytes leave the machine.
using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Vigil;
class ScannerControls
{
    static int Main(string[] args)
    {
        if(args.Length!=1)return 64;
        Detection.DirectoryPath=Path.GetFullPath(args[0]);
        var folders=new []{ Environment.SystemDirectory,
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),@"Microsoft.NET\Framework64\v4.0.30319"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),@"Microsoft.NET\assembly\GAC_MSIL") };
        var seen=new HashSet<string>();
        var report=new Report();
        using(var d=new Detection(report,CancellationToken.None)){
            Console.WriteLine("VDB {0} entries {1} rules {2}",report.revision,report.hashes,report.rules);
            foreach(var dir in folders){
                var files=Directory.EnumerateFiles(dir,"*.*",dir.EndsWith("GAC_MSIL")?SearchOption.AllDirectories:SearchOption.TopDirectoryOnly)
                    .Where(x=>x.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)||x.EndsWith(".dll",StringComparison.OrdinalIgnoreCase))
                    .OrderBy(x=>x).ToArray();
                int count=0,skip=0,exact=0,warning=0,signal=0,partial=0;
                long bytes=0;
                foreach(string path in files){
                    try{
                        var attr=File.GetAttributes(path);
                        if((attr&(FileAttributes.ReparsePoint|FileAttributes.Offline))!=0 || new FileInfo(path).Length>8*1024*1024){skip++;continue;}
                        Storage.CheckAncestors(path);
                        var b=Storage.ReadBounded(path,8*1024*1024);
                        if(b.Length==0 || !seen.Add(Storage.Digest(b))){skip++;continue;}
                        var r=new Report();d.Bind(r);
                        d.Scan(b,b.Length,Path.GetFileName(path),true);
                        if(r.peCount==0){skip++;continue;}
                        count++;bytes+=b.Length;
                        if(r.threats>0)exact++;
                        if(r.warnings>0)warning++;
                        if(r.signals>0)signal++;
                        if(r.skipped>0)partial++;
                    }catch(IOException){skip++;}catch(UnauthorizedAccessException){skip++;}
                }
                Console.WriteLine("{0}: PE={1} excluded={2} indicators={3} warnings={4} ML={5} partial={6} bytes={7}",Path.GetFileName(dir),count,skip,exact,warning,signal,partial,bytes);
            }
            foreach(string path in new[]{"Vigil.exe","vigil-cli.exe","VigilGuard.exe","VigilProbe.exe"}) {
                var b=File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(Detection.DirectoryPath),path));
                var r=new Report();d.Bind(r);d.Scan(b,b.Length,path,true);
                Console.WriteLine("{0}: exact={1} warnings={2} ML={3}",path,r.threats,r.warnings,r.signals);
            }
        }
        return 0;
    }
}
