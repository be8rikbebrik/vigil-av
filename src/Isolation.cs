using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Vigil
{
    internal static class Isolation
    {
        [StructLayout(LayoutKind.Sequential)]
        struct Capabilities { public IntPtr sid,capabilityList; public uint count,reserved; }
        [StructLayout(LayoutKind.Sequential)]
        struct Startup {
            public int size;
            public IntPtr reserved,desktop,title;
            public uint x,y,cx,cy,cols,lines,fill,flags;
            public ushort show,reserved2;
            public IntPtr buffer,input,output,error,attrs;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Child { public IntPtr process,thread; public uint pid,tid; }
        [StructLayout(LayoutKind.Sequential)]
        struct Limits {
            public long processTime,jobTime;
            public uint flags;
            public UIntPtr minimum,maximum;
            public uint processes;
            public UIntPtr affinity;
            public uint pri,schedule;
            public ProcessWatch.Counters io;
            public UIntPtr memory,jobMemory,peakProcess,peakJob;
        }
        [DllImport("userenv.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int CreateAppContainerProfile(string name,string display,string description,IntPtr caps,uint count,out IntPtr sid);
        [DllImport("userenv.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int DeleteAppContainerProfile(string name);
        [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr sid);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr name,IntPtr value,IntPtr size,IntPtr old,IntPtr len);
        [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool CreateProcess(string app,StringBuilder cmd,IntPtr p,IntPtr t,bool inherit,uint flags,
                                        IntPtr env,string cwd,ref Startup start,out Child child);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern IntPtr CreateJobObject(IntPtr attributes,IntPtr name);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool SetInformationJobObject(IntPtr job,int type,ref Limits value,int length);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h,uint ms);
        [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h,out uint code);
        [DllImport("advapi32.dll",SetLastError=true)]
        static extern bool OpenProcessToken(IntPtr process,uint rights,out IntPtr token);
        [DllImport("advapi32.dll",SetLastError=true)]
        static extern bool GetTokenInformation(IntPtr token,int kind,IntPtr buffer,uint len,out uint needed);
        static void Native(bool ok,string part)
        {
            if(!ok){var e=new Win32Exception();throw new IOException(part+" · "+e.Message+" ("+e.NativeErrorCode+")",e);}
        }
        // Verify AppContainer membership, capability count and the exact freshly allocated package SID.
        internal static bool Restricted(IntPtr process,SecurityIdentifier expected)
        {
            IntPtr token;
            if(!OpenProcessToken(process,8,out token))return false;
            IntPtr data=Marshal.AllocHGlobal(4096);
            try {
                uint got;
                if(!GetTokenInformation(token,29,data,4096,out got) || Marshal.ReadInt32(data)!=1)return false;
                if(!GetTokenInformation(token,30,data,4096,out got) || Marshal.ReadInt32(data)!=0)return false;
                if(!GetTokenInformation(token,31,data,4096,out got))return false;
                var ptr=Marshal.ReadIntPtr(data);
                return ptr!=IntPtr.Zero && (expected==null || expected.Equals(new SecurityIdentifier(ptr)));
            } finally { Marshal.FreeHGlobal(data);CloseHandle(token); }
        }
        static IntPtr Job()
        {
            IntPtr job=CreateJobObject(IntPtr.Zero,IntPtr.Zero);
            Native(job!=IntPtr.Zero,"Job");
            try {
                // One process, max 512 MiB committed, terminate the job when its last handle closes.
                var limits=new Limits {flags=0x2000|0x100|8,processes=1,memory=(UIntPtr)(512u*1024*1024)};
                Native(SetInformationJobObject(job,9,ref limits,Marshal.SizeOf(typeof(Limits))),"Лимиты");
                return job;
            } catch{CloseHandle(job);throw;}
        }
        static void Attribute(IntPtr attrs,int key,IntPtr value,int size)
        {
            Native(UpdateProcThreadAttribute(attrs,0,(IntPtr)key,value,(IntPtr)size,IntPtr.Zero,IntPtr.Zero),"Атрибут "+key);
        }
        static Child Launch(string dir,IntPtr sid,IntPtr job,IntPtr input,IntPtr output)
        {
            string worker=Path.Combine(dir,"VigilProbe.exe");
            IntPtr size=IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero,3,0,ref size);
            if(size.ToInt64()<1 || size.ToInt64()>65536)throw new IOException("Недоступны атрибуты изоляции.");
            var list=Marshal.AllocHGlobal(size);
            int capsSize=Marshal.SizeOf(typeof(Capabilities));
            var caps=Marshal.AllocHGlobal(capsSize);
            var pair=Marshal.AllocHGlobal(2*IntPtr.Size);
            var jobptr=Marshal.AllocHGlobal(IntPtr.Size);
            string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var env=Marshal.StringToHGlobalUni("APPDATA="+Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)+
                "\0LOCALAPPDATA="+local+"\0PATH="+Environment.SystemDirectory+"\0SystemRoot="+windows+
                "\0TEMP="+Path.GetTempPath()+"\0TMP="+Path.GetTempPath()+
                "\0USERPROFILE="+Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)+"\0WINDIR="+windows+"\0\0");
            bool initialized=false;
            try {
                initialized=InitializeProcThreadAttributeList(list,3,0,ref size);
                Native(initialized,"Список атрибутов");
                Marshal.StructureToPtr(new Capabilities { sid=sid },caps,false);
                Attribute(list,0x20009,caps,capsSize);
                Marshal.WriteIntPtr(pair,input);Marshal.WriteIntPtr(pair,IntPtr.Size,output);
                Attribute(list,0x20002,pair,2*IntPtr.Size);
                Marshal.WriteIntPtr(jobptr,job);
                Attribute(list,0x2000D,jobptr,IntPtr.Size);
                var start=new Startup {size=Marshal.SizeOf(typeof(Startup)),flags=0x100,input=input,output=output,error=output,attrs=list};
                Child child;
                Native(CreateProcess(worker,new StringBuilder("\""+worker+"\""),IntPtr.Zero,IntPtr.Zero,true,
                    0x04000000|0x00080000|0x400,env,dir,ref start,out child),"Запуск AppContainer");
                return child;
            } finally {
                if(initialized)DeleteProcThreadAttributeList(list);
                Marshal.FreeHGlobal(list);Marshal.FreeHGlobal(caps);Marshal.FreeHGlobal(pair);Marshal.FreeHGlobal(jobptr);Marshal.FreeHGlobal(env);
            }
        }
        static Report Exchange(Stream send,Stream recv,byte[] content)
        {
            var outbox=new BinaryWriter(send);
            outbox.Write(content.Length);outbox.Write(content);outbox.Flush();
            var inbox=new BinaryReader(recv);
            int size=inbox.ReadInt32();
            if(size<2 || size>1024*1024)throw new InvalidDataException("Недопустимый размер ответа анализатора.");
            byte[] data=inbox.ReadBytes(size);
            if(data.Length!=size)throw new EndOfStreamException();
            return new JavaScriptSerializer {MaxJsonLength=1024*1024,RecursionLimit=10}.Deserialize<Report>(Encoding.UTF8.GetString(data));
        }
        static Report Execute(string dir,IntPtr sid,byte[] bytes,CancellationToken cancel)
        {
            using(var send=new AnonymousPipeServerStream(PipeDirection.Out,HandleInheritability.Inheritable))
            using(var recv=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable)){
                var job=Job();
                Child child=default(Child);
                Task<Report> io=null;
                try {
                    child=Launch(dir,sid,job,send.ClientSafePipeHandle.DangerousGetHandle(),recv.ClientSafePipeHandle.DangerousGetHandle());
                    send.DisposeLocalCopyOfClientHandle();recv.DisposeLocalCopyOfClientHandle();
                    if(!Restricted(child.process,new SecurityIdentifier(sid)))throw new IOException("Ограничения AppContainer не подтверждены. Данные не переданы.");
                    io=Task.Run(()=>Exchange(send,recv,bytes));
                    int signaled=WaitHandle.WaitAny(new[]{((IAsyncResult)io).AsyncWaitHandle,cancel.WaitHandle},45000);
                    cancel.ThrowIfCancellationRequested();
                    if(signaled!=0 || WaitForSingleObject(child.process,2500)!=0)throw new IOException("Песочница превысила лимит времени.");
                    uint code;
                    Native(GetExitCodeProcess(child.process,out code),"Завершение проверки");
                    if(io.IsFaulted)throw new IOException("Анализатор завершился без результата (0x"+code.ToString("X8")+"). "+io.Exception.GetBaseException().Message);
                    var answer=io.Result;
                    if(answer==null || code!=0 || answer.state!="ok")throw new IOException(answer==null?"Пустой ответ.":answer.note);
                    return answer;
                } finally {
                    CloseHandle(job);
                    if(child.thread!=IntPtr.Zero)CloseHandle(child.thread);
                    if(child.process!=IntPtr.Zero){WaitForSingleObject(child.process,3000);CloseHandle(child.process);}
                    if(io!=null && !io.IsCompleted)try{io.Wait(1200);}catch(AggregateException){}
                }
            }
        }
        static void Prepare(string bundle,string dir,IntPtr sid)
        {
            Directory.CreateDirectory(dir);
            Storage.CheckAncestors(Path.Combine(dir,"placeholder"));
            var acl=Directory.GetAccessControl(dir);
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            Directory.SetAccessControl(dir,acl);
            foreach(string name in new[]{"VigilProbe.exe","yara_x_capi.dll"}){
                string source=Path.Combine(bundle,name);
                Storage.CheckAncestors(source);
                if((File.GetAttributes(source)&FileAttributes.ReparsePoint)!=0)throw new IOException("Ссылка вместо компонента Vigil.");
                File.Copy(source,Path.Combine(dir,name),false);
            }
            Storage.Atomic(Path.Combine(dir,"rules","vigil.vdb"),Catalog.ActivePackage(),false);
        }
        static void Cleanup(string dir)
        {
            if(!Directory.Exists(dir))return;
            foreach(string name in new[]{"VigilProbe.exe","yara_x_capi.dll",@"rules\vigil.vdb"}){
                string file=Path.Combine(dir,name);
                if(!File.Exists(file))continue;
                Storage.CheckAncestors(file);
                File.Delete(file);
            }
            string rules=Path.Combine(dir,"rules");
            if(Directory.Exists(rules))Directory.Delete(rules,false);
            Directory.Delete(dir,false);
        }
        internal static Report Inspect(string path,CancellationToken cancel)
        {
            string file=Storage.Canonical(path);
            var sw=Stopwatch.StartNew();
            Storage.CheckAncestors(file);
            if((File.GetAttributes(file)&(FileAttributes.ReparsePoint|FileAttributes.Directory|FileAttributes.Offline))!=0)
                throw new IOException("Выберите отдельный локальный файл без ссылок.");
            byte[] bytes;
            using(var f=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read)){
                Vault.VerifyPath(f.SafeFileHandle,file);
                if(f.Length<1 || f.Length>Scanner.Limit)throw new IOException("Выберите непустой файл до 64 МиБ.");
                bytes=new BinaryReader(f).ReadBytes((int)f.Length);
                if(bytes.Length!=f.Length)throw new EndOfStreamException();
            }
            string name="Vigil.Probe."+Guid.NewGuid().ToString("N");
            string dir=Storage.FileAt(name);
            IntPtr sid=IntPtr.Zero;
            Report result=null;
            bool incomplete=false;
            try {
                cancel.ThrowIfCancellationRequested();
                int hr=CreateAppContainerProfile(name,name,"Vigil isolated file inspection",IntPtr.Zero,0,out sid);
                if(hr<0 || sid==IntPtr.Zero)throw new IOException("Профиль AppContainer недоступен. Код 0x"+hr.ToString("X8"));
                Prepare(AppDomain.CurrentDomain.BaseDirectory,dir,sid);
                result=Execute(dir,sid,bytes,cancel);
                if(result.kind!="sandbox" || result.hash!=Storage.Digest(bytes) || result.scanned<1 || result.details==null ||
                   result.details.Count>100 || result.revision!=Catalog.Current().revision) throw new IOException("Ответ изолятора не прошёл проверку.");
                result.target=file;
                foreach(var item in result.details)
                    if(item.path!=null && item.path.StartsWith("sample",StringComparison.Ordinal))item.path=file+item.path.Substring(6);
                string risk=Scanner.NameRisk(file);
                if(risk!=null)result.Add(file,"warning",risk,"filename",result.hash);
                result.isolation="AppContainer";
                result.note="Отдельный процесс без сетевых разрешений. Только подписанные правила. Файл не запускался.";
            } finally {
                Array.Clear(bytes,0,bytes.Length);
                if(sid!=IntPtr.Zero){
                    FreeSid(sid);
                    if(DeleteAppContainerProfile(name)<0)incomplete=true;
                }
                try{Cleanup(dir);}catch(Exception){incomplete=true;}
            }
            if(incomplete)result.note+=" Не удалось полностью убрать временные компоненты изолятора.";
            result.Finish(sw);
            return result;
        }
    }
}
