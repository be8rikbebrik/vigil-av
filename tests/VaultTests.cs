using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Vigil;

static class VaultTests
{
    static bool Rejected(Action test)
    {
        try {test();return false;}
        catch(IOException){return true;}
        catch(InvalidDataException){return true;}
        catch(System.Security.Cryptography.CryptographicException){return true;}
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool CreateHardLink(string link,string existing,IntPtr reserved);
    static string StreamText(string path,string stream,string text)
    {
        using(var h=CreateFile(path+":"+stream,text==null?0x80000000U:0x40000000U,7,IntPtr.Zero,text==null?3U:1U,0,IntPtr.Zero)) {
            if(h.IsInvalid) throw new Exception("Test stream error "+Marshal.GetLastWin32Error());
            using(var f=new FileStream(h,text==null?FileAccess.Read:FileAccess.Write)){
                if(text==null)return new StreamReader(f).ReadToEnd();
                var b=Encoding.UTF8.GetBytes(text);f.Write(b,0,b.Length);return text;
            }
        }
    }
    public static void Run(string temp,Action<bool,string> check)
    {
        var signals=new Report();
        signals.Add("example","signal","model");
        signals.Finish(Stopwatch.StartNew());
        check(signals.state=="signal" && signals.signals==1 && signals.warnings+signals.threats+signals.skipped==0,"ML advisory separated from rule and hash matches");
        string file=Path.Combine(temp,"документ.txt"),dest=Path.Combine(temp,"копия.txt");
        string text="Inert text for encrypted restore testing.";
        File.WriteAllText(file,text);
        var hash=Storage.Digest(File.ReadAllBytes(file));
        check(Rejected(()=>Vault.Isolate(file,new string('0',64),"test")) && File.ReadAllText(file)==text,"Changed content never moved");
        using(var f=File.OpenRead(file))
            check(Rejected(()=>Vault.Isolate(file,hash,"test")) && File.Exists(file),"Locked file stays in place");
        var entry=Vault.Snapshot(file,hash);
        check(File.ReadAllText(file)==text && entry.kind==Vault.Recovery,"Snapshot keeps source");
        check(Rejected(()=>Vault.Restore(Vault.Recovery,entry.id,file)) && File.ReadAllText(file)==text,"Restore cannot overwrite original");
        string stream="[ZoneTransfer]\r\nZoneId=3\r\n";
        StreamText(file,"Zone.Identifier",stream);
        var item=Vault.Isolate(file,hash,"test");
        int broken;
        var list=Vault.List(Vault.Quarantine,out broken);
        var target=Path.Combine(Vault.Folder(Vault.Quarantine),item.id+".vlt");
        byte[] bytes=File.ReadAllBytes(target);
        string raw=Encoding.UTF8.GetString(bytes);
        check(list.Single().id==item.id && broken==0 && !File.Exists(file) && !raw.Contains(text) && !raw.Contains(file) && !raw.Contains(hash),"Quarantine encrypted metadata and payload");
        Vault.Restore(Vault.Quarantine,item.id,dest);
        check(File.ReadAllText(dest)==text && StreamText(dest,"Zone.Identifier",null)==stream,"Exact restore with Zone.Identifier");
        check(Rejected(()=>Vault.Restore(Vault.Quarantine,"../"+entry.id,file)),"Invalid copy ID rejected");
        bytes[bytes.Length-7]^=1;File.WriteAllBytes(target,bytes);
        check(Rejected(()=>Vault.Restore(Vault.Quarantine,item.id,file)) && !File.Exists(file),"Corrupt vault payload never restored");
        Vault.Restore(Vault.Recovery,entry.id,file);
        check(File.ReadAllText(file)==text,"Recovery copy restores cleanly");
        Vault.Forget(Vault.Recovery,entry.id);
        check(Vault.List(Vault.Recovery,out broken).Count==0 && File.Exists(file),"Remove one copy without touching restored file");
        StreamText(file,"Extra","additional stream");
        check(Rejected(()=>Vault.Isolate(file,hash,"test")) && File.Exists(file),"Unknown alternate stream prevents data loss");
        var link=Path.Combine(temp,"hard.txt");
        check(CreateHardLink(link,dest,IntPtr.Zero) && Rejected(()=>Vault.Isolate(dest,hash,"test")) && File.Exists(dest),"Hard linked files refused");
        var export=Directory.CreateDirectory(Path.Combine(temp,"export")).FullName;
        foreach(string name in new[]{"one","two"}){
            var folder=Directory.CreateDirectory(Path.Combine(temp,name)).FullName;
            var path=Path.Combine(folder,"same.txt");
            File.WriteAllText(path,name);Vault.Snapshot(path,Storage.Digest(File.ReadAllBytes(path)));
        }
        var batch=Vault.RestoreDocuments(export,System.Threading.CancellationToken.None,delegate{});
        check(batch.restored==2 && batch.failed==0 && Storage.Within(export,batch.folder) &&
            Directory.GetFiles(batch.folder).Select(File.ReadAllText).OrderBy(s=>s).SequenceEqual(new[]{"one","two"}),
            "Bulk recovery uses distinct names and excludes all quarantine entries");
        var cancelled=Vault.RestoreDocuments(export,new System.Threading.CancellationToken(true),delegate{});
        check(cancelled.cancelled && cancelled.restored==0 && Directory.GetFiles(batch.folder).Length==2,"Cancellation preserves earlier recovery results");
        foreach(var f in Vault.List(Vault.Recovery,out broken))Vault.Forget(Vault.Recovery,f.id);
    }
}
