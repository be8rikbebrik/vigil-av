using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Vigil
{
    // Observe I/O counters for accessible processes in this Windows session.
    // These are cumulative process counters, not evidence that a specific file was modified.
    internal sealed class ProcessWatch
    {
        [StructLayout(LayoutKind.Sequential)]
        internal struct Counters { public ulong reads,writes,other,readBytes,writeBytes,otherBytes; }
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern SafeProcessHandle OpenProcess(uint rights,bool inherit,int id);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetProcessTimes(SafeProcessHandle h,out long birth,out long end,out long kernel,out long user);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetProcessIoCounters(SafeProcessHandle h,out Counters io);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool QueryFullProcessImageName(SafeProcessHandle h,int flags,StringBuilder name,ref int length);

        sealed class Observation
        {
            public long creation;
            public string path;
            public Counters io;
            public int bursts;
            public DateTime last;
        }
        readonly string root,temp;
        readonly int session,self;
        Dictionary<int,Observation> previous;
        public int Accessible {get; private set;}
        public int Skipped {get; private set;}
        public int Launches {get; private set;}
        public ProcessWatch(string folder)
        {
            root=folder;temp=Path.GetTempPath();
            using(var here=Process.GetCurrentProcess()) {session=here.SessionId; self=here.Id;}
        }
        internal static bool Burst(Counters a,Counters b,double seconds)
        {
            if(seconds<=0 || seconds>12 || b.writeBytes<a.writeBytes || b.writes<a.writes)return false;
            return (b.writes-a.writes)/seconds>=64 && (b.writeBytes-a.writeBytes)/seconds>=4194304;
        }
        public void Sample(Action<string> inspect,Action<string,string> signal)
        {
            var next=new Dictionary<int,Observation>();
            int missed=0;
            DateTime now=DateTime.UtcNow;
            foreach(var p in Process.GetProcesses())using(p)try {
                int id=p.Id;
                if(id==self || p.SessionId!=session)continue;
                using(var h=OpenProcess(0x1000,false,id)) {
                    long start,end,kernel,user;Counters counts;
                    if(h.IsInvalid || !GetProcessTimes(h,out start,out end,out kernel,out user) || !GetProcessIoCounters(h,out counts)){missed++;continue;}
                    Observation row;
                    if(previous==null || !previous.TryGetValue(id,out row) || row.creation!=start){
                        var name=new StringBuilder(2048);int len=name.Capacity;
                        if(!QueryFullProcessImageName(h,0,name,ref len) || !Scanner.Local(name.ToString())){missed++;continue;}
                        row=new Observation{creation=start,path=name.ToString()};
                        if(previous!=null){
                            Launches++;
                            if(Storage.Within(root,row.path) || Storage.Within(temp,row.path)) inspect(row.path);
                        }
                    } else {
                        row.bursts=Burst(row.io,counts,(now-row.last).TotalSeconds)?row.bursts+1:0;
                        if(row.bursts==2) {
                            signal(row.path,"Высокая частота и объём записи два интервала подряд. Счётчики включают все устройства ввода-вывода. Связь с изменением конкретных файлов не установлена.");
                            if(Storage.Within(root,row.path) || Storage.Within(temp,row.path)) inspect(row.path);
                        }
                    }
                    row.io=counts;row.last=now;next[id]=row;
                }
            } catch(System.ComponentModel.Win32Exception){missed++;}
              catch(InvalidOperationException){missed++;}
              catch(IOException){missed++;}
              catch(ArgumentException){missed++;}
            previous=next;Accessible=next.Count;Skipped=missed;
        }
    }
}
