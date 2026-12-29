using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Web.Script.Serialization;

namespace Vigil
{
    public sealed class Publisher
    {
        public string status, name, certificate, issuer, code;
        public int files, alerts;
        public bool historyAvailable;
    }
    public sealed class Sightings
    {
        public List<string> files=new List<string>();
        public List<string> alerts=new List<string>();
        public long seen;
    }

    internal static class Trust
    {
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        struct Info
        {
            public uint size;
            public IntPtr path,handle,subject;
        }
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        struct Data
        {
            public uint size;
            public IntPtr policy,sip;
            public uint ui,revocation,choice;
            public IntPtr info;
            public uint action;
            public IntPtr state,url;
            public uint flags,context;
            public IntPtr settings;
        }
        [DllImport("wintrust.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int WinVerifyTrust(IntPtr hwnd,ref Guid action,ref Data data);
        [DllImport("wintrust.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr data,uint index,bool counter,uint counterIndex);
        [DllImport("wintrust.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer,uint index);

        public static Publisher Inspect(string path,FileStream file)
        {
            var result=new Publisher {status="unknown"};
            var action=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            var info=new Info {size=(uint)Marshal.SizeOf(typeof(Info)),path=Marshal.StringToCoTaskMemUni(path),
                               handle=file.SafeFileHandle.DangerousGetHandle()};
            // WTD_UI_NONE, WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY, cache-only retrieval.
            // No online revocation check. Only attribute the signer from the verified chain.
            var data=new Data {size=(uint)Marshal.SizeOf(typeof(Data)),ui=2,choice=1,action=1,flags=0x1000|0x10,
                               info=Marshal.AllocCoTaskMem((int)info.size)};
            try {
                Marshal.StructureToPtr(info,data.info,false);
                int hr=WinVerifyTrust(new IntPtr(-1),ref action,ref data);
                result.code="0x"+hr.ToString("X8");
                if(hr!=0) {
                    result.status=(uint)hr==0x800B0100U?"unsigned":(uint)hr==0x80096010U?"modified":"unverified";
                    return result;
                }
                result.status="valid";
                var provider=WTHelperProvDataFromStateData(data.state);
                if(provider==IntPtr.Zero) return result;
                var signer=WTHelperGetProvSignerFromChain(provider,0,false,0);
                if(signer==IntPtr.Zero) return result;
                var raw=WTHelperGetProvCertFromChain(signer,0);
                if(raw==IntPtr.Zero || Marshal.ReadInt32(raw)<2*IntPtr.Size) return result;
                var ctx=Marshal.ReadIntPtr(raw,IntPtr.Size);
                if(ctx==IntPtr.Zero) return result;
                using(var cert=new X509Certificate2(ctx)){
                    result.name=cert.GetNameInfo(X509NameType.SimpleName,false);
                    result.issuer=cert.GetNameInfo(X509NameType.SimpleName,true);
                    result.certificate=Storage.Digest(cert.RawData);
                }
            } catch(Exception ex) { result.code=ex.GetType().Name; }
            finally {
                if(data.state!=IntPtr.Zero){ data.action=2; WinVerifyTrust(new IntPtr(-1),ref action,ref data); }
                Marshal.FreeCoTaskMem(data.info);
                Marshal.FreeCoTaskMem(info.path);
                GC.KeepAlive(file);
            }
            return result;
        }
        // Per-user prevalence is evidence, never a scanner exemption.
        static void Remember(Publisher signer,string fileHash,bool attention)
        {
            if(signer.status!="valid" || !Storage.IsHash(signer.certificate) || !Storage.IsHash(fileHash)) return;
            try {
                string path=Storage.FileAt("publishers.bin");
                Directory.CreateDirectory(Storage.Home);
                using(var lease=File.Open(path+".lock",FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None)){
                    var js=new JavaScriptSerializer {MaxJsonLength=4194304};
                    var ledger=File.Exists(path)?js.Deserialize<Dictionary<string,Sightings>>(
                        System.Text.Encoding.UTF8.GetString(Storage.Unprotect(Storage.ReadBounded(path,4194304)))):
                        new Dictionary<string,Sightings>();
                    Sightings row;
                    if(!ledger.TryGetValue(signer.certificate,out row)){
                        if(ledger.Count>=256) ledger.Remove(ledger.OrderBy(x=>x.Value.seen).First().Key);
                        ledger[signer.certificate]=row=new Sightings();
                    }
                    row.files.Remove(fileHash);
                    row.files.Insert(0,fileHash);
                    if(row.files.Count>64) row.files.RemoveAt(row.files.Count-1);
                    row.alerts.RemoveAll(h=>!row.files.Contains(h));
                    if(attention && !row.alerts.Contains(fileHash)) row.alerts.Add(fileHash);
                    row.seen=DateTime.UtcNow.Ticks;
                    Storage.Atomic(path,Storage.Protect(System.Text.Encoding.UTF8.GetBytes(js.Serialize(ledger))),true);
                    signer.historyAvailable=true;signer.files=row.files.Count;signer.alerts=row.alerts.Count;
                }
            } catch(Exception) { signer.historyAvailable=false; }
        }
        public static void Record(string path,FileStream stream,Report r,bool single)
        {
            string ext=Path.GetExtension(path).ToLowerInvariant();
            if(!(single && (r.score.HasValue || new[]{".exe",".dll",".sys",".scr",".msi",".ocx",".cpl",".cab"}.Contains(ext)))) return;
            r.publisher=Inspect(path,stream);
            if(r.publisher.status=="modified")
                r.Add(path,"warning","Содержимое файла не соответствует встроенной подписи.","Authenticode",r.hash);
            Remember(r.publisher,r.hash,r.threats+r.warnings>0);
        }
    }
}
