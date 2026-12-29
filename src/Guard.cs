using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace Vigil
{
    public sealed class GuardConfig
    {
        public string folder;
        public bool recovery,processes,updates,quarantine;
        public void Validate()
        {
            string path=Storage.Canonical(folder);
            if(!Directory.Exists(path) || Path.GetPathRoot(path)==path || Storage.Within(path,Storage.Home) ||
               (File.GetAttributes(path)&(FileAttributes.ReparsePoint|FileAttributes.Offline))!=0)
                throw new IOException("Выберите отдельную доступную локальную папку без ссылок и хранилища Vigil.");
            Vault.UserPath(path);
            folder=path;
        }
    }
    public sealed class GuardEvent
    {
        public string utc,level,kind,path,reason,digest,source;
    }
    public sealed class GuardState
    {
        public string id,folder,started,updated,error,last,updateResult;
        public bool running,initializing,frozen,processes,recovery,updates,quarantine;
        public int isolated;
        public int scanned,skipped,queued,warnings,signals,threats,observed,inaccessible,launches,copies,overflows;
        public long revision,copyBytes;
        public List<GuardEvent> events=new List<GuardEvent>();
        public bool Alive {
            get {
                DateTime utc;
                if(!running || !DateTime.TryParse(updated,null,System.Globalization.DateTimeStyles.RoundtripKind,out utc))return false;
                var age=(DateTime.UtcNow-utc).TotalSeconds;
                return age>=-5 && age<12;
            }
        }
        internal GuardState Copy()
        {
            var clone=(GuardState)MemberwiseClone();
            clone.events=new List<GuardEvent>(events);
            return clone;
        }
    }
    // Counts different documents, not repeat events from the same application's save operation.
    internal sealed class ActivityWindow
    {
        public const int Limit=12;
        readonly Dictionary<string,DateTime> changes=new Dictionary<string,DateTime>(StringComparer.OrdinalIgnoreCase);
        public bool Record(string path,DateTime now)
        {
            if(!Vault.Document(path)) return false;
            foreach(string name in changes.Where(p=>now-p.Value>TimeSpan.FromSeconds(8)).Select(p=>p.Key).ToList())changes.Remove(name);
            changes[path]=now;
            if(changes.Count<Limit)return false;
            changes.Clear();return true;
        }
    }
    internal sealed class Guard
    {
        sealed class Pending
        {
            internal string path;
            internal bool process;
            internal int attempt;
            internal DateTime due;
        }
        readonly object gate=new object();
        readonly GuardConfig config;
        readonly GuardState state;
        readonly ActivityWindow recent=new ActivityWindow();
        readonly Dictionary<string,Pending> queue=new Dictionary<string,Pending>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> copied=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Queue<GuardEvent> outgoing=new Queue<GuardEvent>();
        bool resync,overflow,quota,watchFailed,coverageWarning;
        DateTime heartbeat;
        public Guard(GuardConfig options,GuardState previous)
        {
            options.Validate();
            config=options;
            state=new GuardState {id=Guid.NewGuid().ToString("N"),folder=options.folder,processes=options.processes,
              recovery=options.recovery,updates=options.updates,quarantine=options.quarantine,started=DateTime.UtcNow.ToString("o")};
            if(previous!=null && previous.folder.Equals(options.folder,StringComparison.OrdinalIgnoreCase)) {
                state.frozen=previous.frozen;
                state.events=previous.events.Take(48).ToList();
            }
        }
        public GuardState View()
        {
            lock(gate){state.queued=queue.Count;return state.Copy();}
        }
        void Event(string level,string kind,string path,string reason,string digest,string source)
        {
            var e=new GuardEvent{utc=DateTime.UtcNow.ToString("o"),level=level,kind=kind,path=path,
                reason=reason.Length>430?reason.Substring(0,429)+"…":reason,digest=digest,source=source};
            lock(gate) {
                state.events.Insert(0,e);
                if(state.events.Count>48)state.events.RemoveAt(state.events.Count-1);
                if(outgoing.Count<64)outgoing.Enqueue(e);
            }
        }
        void Overflow()
        {
            lock(gate) {
                resync=true;
                if(overflow)return;
                overflow=true;state.overflows++;
                if(config.recovery)state.frozen=true;
                Event("warning","overflow",config.folder,"Потеряны события папки. Начат повторный обход. Проверьте журнал и сохранённые копии.",null,"FileSystemWatcher");
            }
        }
        void Touch(string path)
        {
            lock(gate) {
                if(state.frozen || !recent.Record(path,DateTime.UtcNow))return;
                state.frozen=true;
                Event("warning","burst",config.folder,"За 8 секунд изменились, переименованы или удалены не менее 12 документов. Возможна массовая обработка. Новые копии приостановлены, прежние сохранены.",null,"Vigil");
            }
        }
        void Enqueue(string path,bool process,int delay,int attempt)
        {
            if(!process && !Storage.Within(config.folder,path))return;
            if(Storage.Within(Storage.Home,path))return;
            lock(gate) {
                Pending item;
                if(!queue.TryGetValue(path,out item)){
                    if(queue.Count>=4096){Overflow();return;}
                    queue[path]=item=new Pending{path=path};
                } else if(attempt>0) return;
                item.process|=process;
                item.attempt=attempt;
                item.due=DateTime.UtcNow.AddMilliseconds(delay);
            }
        }
        void FileChanged(string path,bool changed,bool removed)
        {
            try {
                if(changed)Touch(path);
                if(removed) { lock(gate)queue.Remove(path); }
                else Enqueue(path,false,650,0);
            } catch(Exception){Overflow();}
        }
        FileSystemWatcher Watch()
        {
            var w=new FileSystemWatcher(config.folder){IncludeSubdirectories=true,InternalBufferSize=65536,
                NotifyFilter=NotifyFilters.LastWrite|NotifyFilters.Size|NotifyFilters.FileName|NotifyFilters.DirectoryName};
            w.Created+=(o,e)=>FileChanged(e.FullPath,false,false);
            w.Changed+=(o,e)=>FileChanged(e.FullPath,true,false);
            w.Deleted+=(o,e)=>FileChanged(e.FullPath,true,true);
            w.Renamed+=(o,e)=>{FileChanged(e.OldFullPath,true,true);FileChanged(e.FullPath,false,false);};
            w.Error+=(o,e)=>{
                if(e.GetException() is InternalBufferOverflowException)Overflow();
                else lock(gate)watchFailed=true;
            };
            try {w.EnableRaisingEvents=true;return w;} catch{w.Dispose();throw;}
        }
        void Miss(string path,string reason)
        {
            lock(gate){
                state.skipped++;
                if(coverageWarning)return;
                coverageWarning=true;
            }
            Event("skip","coverage",path,reason,null,"Vigil");
        }
        // Directory enumeration is incremental. Newly changed files take priority over the initial walk.
        IEnumerable<string> Walk(string root,CancellationToken cancel)
        {
            var dirs=new Stack<string>();
            dirs.Push(root);
            while(dirs.Count>0) {
                cancel.ThrowIfCancellationRequested();
                string path=dirs.Pop();
                IEnumerator<string> files=null;
                try {
                    Storage.CheckAncestors(Path.Combine(path,"entry"));
                    files=Directory.EnumerateFileSystemEntries(path).GetEnumerator();
                } catch(Exception ex){ Miss(path,ex.Message); }
                if(files==null) continue;
                using(files)while(true) {
                    cancel.ThrowIfCancellationRequested();
                    string item;
                    try {
                        if(!files.MoveNext())break;
                        item=files.Current;
                    } catch(Exception ex){Miss(path,ex.Message);break;}
                    FileAttributes attrs;
                    try {attrs=File.GetAttributes(item);}
                    catch(Exception ex){Miss(item,ex.Message);continue;}
                    if((attrs&(FileAttributes.ReparsePoint|FileAttributes.Offline))!=0){ Miss(item,"Пропущены ссылки или недоступные облачные объекты.");continue; }
                    if((attrs&FileAttributes.Directory)!=0) {
                        if(dirs.Count<32768)dirs.Push(item);else Miss(item,"Достигнут предел очереди каталогов.");
                    } else yield return item;
                }
            }
        }
        void Inventory()
        {
            int bad;
            var stored=Vault.List(Vault.Recovery,out bad);
            copied.Clear();
            foreach(var item in stored)copied.Add(item.path);
            lock(gate) {
                state.copies=stored.Count;
                state.copyBytes=stored.Sum(x=>(long)x.size);
                if(bad>0) {
                    state.frozen=true;
                    Event("warning","recovery",config.folder,"Есть нечитаемые резервные копии. Откройте хранилище.",null,"Vigil");
                }
            }
        }
        void Capture(Report r)
        {
            string path=r.target;
            if(!config.recovery || r.state!="ok" || r.hash==null || !Vault.Document(path) ||
               !Storage.Within(config.folder,path) || copied.Contains(path))return;
            long size=new FileInfo(path).Length;
            if(size>Vault.DocumentLimit) {Miss(path,"Документ превышает 8 МиБ. Резервная копия не создана.");return;}
            lock(gate) {
                if(state.frozen)return;
                if(state.copies>=Vault.DocumentCount || state.copyBytes+size>Vault.DocumentQuota) {
                    if(!quota) Event("warning","recovery",config.folder,"Достигнут предел резервных копий. Старые копии сохранены.",null,"Vigil");
                    quota=true;
                    return;
                }
            }
            var item=Vault.Snapshot(path,r.hash);
            copied.Add(item.path);
            lock(gate){state.copies++;state.copyBytes+=item.size;}
        }
        // Only a whole-file digest in the verified malicious set qualifies. Never trust a
        // custom rule, model score, filename or a match inside an archive for an automatic move.
        internal static bool Eligible(Catalog catalog,Report report,GuardConfig cfg)
        {
            Indicator indicator;
            return cfg.quarantine && report.kind=="watch" && report.state=="threat" && report.scanned>0 &&
                report.hashOnly==0 && report.skipped==0 && Storage.Within(cfg.folder,report.target) &&
                Storage.IsHash(report.hash) && catalog.entries.TryGetValue(report.hash,out indicator) && !indicator.Vulnerable &&
                report.details.Any(f=>f.level=="threat" && f.path==report.target && report.hash==f.digest &&
                    (f.source==indicator.source || (indicator.source=="LOLDrivers" && f.source=="LOLDrivers/malicious")));
        }
        string QuarantineMatch(Report report)
        {
            if(!config.quarantine || report.threats==0)return "";
            try{
                if(!Eligible(Catalog.Current(),report,config))return "";
                int bad;
                var existing=Vault.List(Vault.Quarantine,out bad);
                if(bad>0 || existing.Count>=256 || existing.Sum(e=>(long)e.size)+report.bytes>1024L*1024*1024)
                    return " Автоперенос остановлен. Проверьте доступность и объём хранилища.";
                Vault.Isolate(report.target,report.hash,"Фоновая защита · SHA-256");
                lock(gate)state.isolated++;
                return " Файл перемещён в зашифрованный карантин.";
            } catch(Exception e){return " Автоперенос не подтверждён. "+e.Message;}
        }
        void Process(Pending item,Detection d,ref byte[] buffer,CancellationToken cancel)
        {
            string path=item.path;
            if(Directory.Exists(path)){
                if(!item.process)lock(gate)resync=true;
                return;
            }
            if(!File.Exists(path))return;
            var r=Scanner.Watch(path,item.process?"process":"watch",d,ref buffer,cancel);
            if(r.scanned==0 && r.hashOnly==0 && item.attempt<3 && (r.skipped>0 || r.empty>0)){
                Enqueue(path,item.process,600*(item.attempt+1),item.attempt+1);return;
            }
            lock(gate){
                state.last=path;
                if(r.scanned+r.hashOnly>0)state.scanned++;
                state.skipped+=r.skipped+r.empty;
                state.signals+=r.signals;
                state.warnings+=r.warnings;
                state.threats+=r.threats;
            }
            var hit=r.details.OrderByDescending(x=>x.level=="threat"?3:x.level=="warning"?2:x.level=="signal"?1:0).FirstOrDefault();
            if(hit!=null && hit.level!="skip"){
                var why=hit.reason+QuarantineMatch(r);
                if(r.publisher!=null && r.publisher.name!=null)why+=" Подпись — "+r.publisher.name+".";
                Event(hit.level,r.kind,path,why,r.hash,hit.source);
            } else if(item.process && r.publisher!=null) {
                Event("info","process",path,r.publisher.status=="valid"?"Подпись проверена. "+r.publisher.name:"Запущена программа из наблюдаемой или временной папки. Доверенная подпись не подтверждена.",r.hash,"Authenticode");
            }
            try {Capture(r);} catch(Exception e){Miss(path,"Копия не создана. "+e.Message);}
        }
        public void UpdateResult(string result)
        {
            lock(gate)state.updateResult=result;
        }
        void Pulse(Action<GuardState> publish,Action<GuardEvent> notify,bool last)
        {
            var now=DateTime.UtcNow;
            GuardEvent[] pending;
            lock(gate){
                if(!last && outgoing.Count==0 && now<heartbeat)return;
                heartbeat=now.AddSeconds(2);
                pending=outgoing.ToArray();outgoing.Clear();
                state.updated=now.ToString("o");state.running=!last;
            }
            publish(View());
            foreach(var e in pending)notify(e);
        }
        public void Run(CancellationToken cancel,Action<GuardState> publish,Action<GuardEvent> notify)
        {
            var buffer=new byte[65536];
            Detection d=null;
            IEnumerator<string> walk=null;
            try {
                var processes=config.processes?new ProcessWatch(config.folder):null;
                var sample=DateTime.MinValue;
                var rules=DateTime.MinValue;
                using(var watcher=Watch()){
                    d=new Detection(new Report(),cancel);
                    lock(gate){state.initializing=true;state.revision=d.Revision;}
                    Pulse(publish,notify,false);
                    if(config.recovery)Inventory();
                    walk=Walk(config.folder,cancel).GetEnumerator();
                    while(!cancel.IsCancellationRequested){
                        var now=DateTime.UtcNow;
                        bool lost;
                        lock(gate)lost=watchFailed;
                        if(lost || !Directory.Exists(config.folder))throw new IOException("Потерян доступ к наблюдаемой папке.");
                        Pulse(publish,notify,false);
                        if(now>=rules) {
                            config.Validate();
                            if(Catalog.Current().revision!=d.Revision){
                                d.Dispose();d=new Detection(new Report(),cancel);
                                lock(gate)state.revision=d.Revision;
                            }
                            rules=now.AddSeconds(15);
                        }
                        if(processes!=null && now>=sample){
                            processes.Sample(p=>Enqueue(p,true,0,0),(p,m)=>Event("signal","io",p,m,null,"I/O"));
                            lock(gate){state.observed=processes.Accessible;state.inaccessible=processes.Skipped;state.launches=processes.Launches;}
                            sample=now.AddSeconds(2);
                        }
                        Pending item=null;
                        lock(gate){
                            item=queue.Values.FirstOrDefault(x=>x.due<=now);
                            if(item!=null)queue.Remove(item.path);
                            if(walk==null && resync){
                                walk=Walk(config.folder,cancel).GetEnumerator();
                                state.initializing=true;overflow=false;resync=false;
                            }
                        }
                        if(item==null && walk!=null){
                            if(walk.MoveNext()) {
                                lock(gate)if(queue.ContainsKey(walk.Current))continue;
                                item=new Pending{path=walk.Current};
                            } else {
                                walk.Dispose();walk=null;lock(gate)state.initializing=false;
                            }
                        }
                        if(item!=null)Process(item,d,ref buffer,cancel);
                        else cancel.WaitHandle.WaitOne(160);
                    }
                }
            } catch(OperationCanceledException){if(!cancel.IsCancellationRequested)throw;}
              catch(Exception e){
                lock(gate)state.error=e.Message;
                Event("error","guard",config.folder,e.Message,null,"Vigil");
                throw;
            } finally {
                if(walk!=null)walk.Dispose();
                if(d!=null)d.Dispose();
                Array.Clear(buffer,0,buffer.Length);
                Pulse(publish,notify,true);
            }
        }
    }
}
