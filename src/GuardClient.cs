using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.ServiceProcess;

namespace Vigil
{
    internal static class GuardClient
    {
        internal const string Config="guard-settings.bin",State="guard-status.bin",Stop="guard-stop.bin",Service="VigilGuard";
        public static string Activation {
            get {return @"Local\VigilAV3_"+System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;}
        }
        [DllImport("shell32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int SHGetKnownFolderPath(ref Guid id,uint flags,IntPtr token,out IntPtr path);
        internal static string Downloads()
        {
            var id=new Guid("374DE290-123F-4565-9164-39C4925E467B");
            IntPtr path;
            Marshal.ThrowExceptionForHR(SHGetKnownFolderPath(ref id,0,IntPtr.Zero,out path));
            try { return Marshal.PtrToStringUni(path); }
            finally { Marshal.FreeCoTaskMem(path); }
        }
        internal static FileStream Lease()
        {
            Directory.CreateDirectory(Storage.Home);
            string file=Storage.FileAt("guard.lock");
            Storage.CheckAncestors(file);
            return new FileStream(file,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
        }
        public static bool Running()
        {
            string path=Storage.FileAt("guard.lock");
            if(!File.Exists(path))return false;
            try {using(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))return false;}
            catch(IOException e){if((e.HResult&65535)==32)return true;throw;}
        }
        public static GuardConfig Options()
        {
            var config=Storage.Read<GuardConfig>(Config);
            if(config!=null)return config;
            return new GuardConfig{folder=Downloads(),processes=true};
        }
        public static void Configure(GuardConfig config)
        {
            using(Lease()){
                config.Validate();Storage.Write(Config,config);
            }
        }
        public static void Acknowledge()
        {
            using(Lease()){
                var state=Storage.Read<GuardState>(State);
                if(state==null || !state.frozen)return;
                state.running=false;state.frozen=false;
                Storage.Write(State,state);
            }
        }
        public static void RequestStop()
        {
            var state=Storage.Read<GuardState>(State);
            if(state!=null && Running())Storage.Write(Stop,state.id);
        }
        public static void Start()
        {
            string root=AppDomain.CurrentDomain.BaseDirectory;
            string path=Path.Combine(root,"VigilGuard.exe");
            if(!File.Exists(path) || (File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)
                throw new IOException("Рядом с Vigil.exe требуется VigilGuard.exe.");
            var config=Options();
            Configure(config);
            using(Process.Start(new ProcessStartInfo(path,"--agent"){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=root})){}
        }
        public static string ServiceStatus()
        {
            try {using(var c=new ServiceController(Service))return c.Status.ToString();}
            catch(InvalidOperationException e){
                var detail=e.InnerException as System.ComponentModel.Win32Exception;
                return detail!=null && detail.NativeErrorCode==1060?"absent":"unknown";
            } catch(Exception){return "unknown";}
        }
    }
}
