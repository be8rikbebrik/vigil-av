// Static inspection only. Never load a package assembly or execute a NuGet package.
using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Threading;
using System.Collections.Generic;
using System.Security.Cryptography;
using Vigil;
internal static class NugetControls
{
    static string Hash(byte[] bytes)
    {
        using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
    }
    static int Main(string[] args)
    {
        var seen=new HashSet<string>();
        var model=new PeRisk(File.ReadAllBytes(args[0]));
        int count=0,pos=0,skip=0;
        var totals=new Dictionary<string,int[]>();
        foreach(string row in File.ReadAllLines(args[1])){
            string[] cols=row.Split(' ');
            byte[] zip=File.ReadAllBytes(Path.Combine(args[2],cols[1]+"."+cols[2]+".nupkg"));
            if(Hash(zip)!=cols[0])throw new InvalidDataException("Package checksum mismatch");
            using(var archive=new ZipArchive(new MemoryStream(zip,false),ZipArchiveMode.Read,false)){
                int budget=128*1024*1024;
                foreach(var entry in archive.Entries){
                    var ext=Path.GetExtension(entry.Name).ToLowerInvariant();
                    if(ext!=".exe" && ext!=".dll")continue;
                    if(entry.Length<1 || entry.Length>8*1024*1024 || entry.Length>budget){skip++;continue;}
                    budget-=(int)entry.Length;
                    byte[] data;
                    using(var f=new BinaryReader(entry.Open()))data=f.ReadBytes((int)entry.Length);
                    if(!seen.Add(Hash(data))){skip++;continue;}
                    var v=PeFeatures.Read(data,data.Length,CancellationToken.None);
                    if(v==null){skip++;continue;}
                    string group=ext+(v[43]>0?" with-certificate-table":" no-certificate-table");
                    if(!totals.ContainsKey(group))totals[group]=new int[2];
                    var scores=totals[group];
                    count++;scores[0]++;
                    if(model.Score(v)>=model.Threshold){scores[1]++;pos++;}
                }
            }
        }
        foreach(var item in totals)Console.WriteLine("{0}: evaluated={1} flags={2}",item.Key,item.Value[0],item.Value[1]);
        Console.WriteLine("NuGet controls: unique qualified={0} flags={1} excluded={2}",count,pos,skip);
        return 0;
    }
}
