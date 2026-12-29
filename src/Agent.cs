using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: AssemblyTitle("Vigil Guard")]
[assembly: AssemblyVersion("0.3.0.0")]
namespace Vigil
{
    internal static class Agent
    {
        sealed class LastRefresh { public string checkedUtc {get;set;} }
        internal static void Refresh(Guard guard)
        {
            try {
                var history=Storage.Read<LastRefresh>("refresh.bin");
                DateTime last;
                if(history!=null && DateTime.TryParse(history.checkedUtc,null,System.Globalization.DateTimeStyles.RoundtripKind,out last)
                    && DateTime.UtcNow>=last && DateTime.UtcNow-last<TimeSpan.FromDays(1)){
                    guard.UpdateResult("Последняя проверка обновлений — "+last.ToLocalTime().ToString("g"));return;
                }
                bool changed=Catalog.Update();
                Storage.Write("refresh.bin",new LastRefresh{checkedUtc=DateTime.UtcNow.ToString("o")});
                guard.UpdateResult(changed?"Установлена новая база.":"Проверено. Новых версий базы нет.");
            } catch(Exception e){guard.UpdateResult("База не обновлена. "+e.Message);}
        }
        internal static void Run(GuardConfig config,CancellationTokenSource stop,Action<GuardEvent> notify,bool service)
        {
            using(GuardClient.Lease()){
                GuardState previous=Storage.Read<GuardState>(GuardClient.State);
                var guard=new Guard(config,previous);
                DateTime check=DateTime.MinValue;
                Task refresh=null;
                guard.Run(stop.Token,state=>{
                    Storage.Write(GuardClient.State,state);
                    if(!state.running)return;
                    if(!service && Storage.Read<string>(GuardClient.Stop)==state.id){stop.Cancel();return;}
                    if(config.updates && check<DateTime.UtcNow && (refresh==null || refresh.IsCompleted)){
                        check=DateTime.UtcNow.AddHours(1);
                        refresh=Task.Run(()=>Refresh(guard));
                    }
                },notify);
            }
        }
        [STAThread] public static int Main(string[] args)
        {
            if(args.Length==1 && args[0]=="--service"){
                ServiceBase.Run(new GuardService());return 0;
            }
            if(args.Length!=1 || args[0]!="--agent")return 64;
            Application.EnableVisualStyles();
            try {
                if(GuardClient.Running())return 0;
                var config=Storage.Read<GuardConfig>(GuardClient.Config);
                if(config==null)return 64;
                using(var ctx=new Tray(config)){
                    Application.Run(ctx);return ctx.Failed?3:0;
                }
            } catch(Exception e) {
                MessageBox.Show("Не удалось запустить фоновую защиту. "+e.Message,"Vigil",MessageBoxButtons.OK,MessageBoxIcon.Warning);
                return 3;
            }
        }
    }

    internal sealed class Tray : ApplicationContext
    {
        readonly CancellationTokenSource stop=new CancellationTokenSource();
        readonly NotifyIcon icon;
        readonly Icon image;
        readonly System.Windows.Forms.Timer timer;
        readonly Task work;
        readonly object gate=new object();
        GuardEvent latest;
        DateTime next;
        public bool Failed {get; private set;}
        public Tray(GuardConfig config)
        {
            image=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            icon=new NotifyIcon{Icon=image,Text="Vigil · защита папки",Visible=true};
            icon.MouseClick+=(s,e)=>ShowWindow();
            icon.BalloonTipClicked+=(s,e)=>ShowWindow();
            work=Task.Run(()=>Agent.Run(config,stop,Alert,false));
            timer=new System.Windows.Forms.Timer{Interval=500};
            timer.Tick+=Tick;
            timer.Start();
        }
        void ShowWindow()
        {
            try {
                using(EventWaitHandle activate=EventWaitHandle.OpenExisting(GuardClient.Activation)){activate.Set();return;}
            } catch(WaitHandleCannotBeOpenedException){}
            try {
                string root=AppDomain.CurrentDomain.BaseDirectory;
                using(Process.Start(new ProcessStartInfo(Path.Combine(root,"Vigil.exe"),"--guard"){WorkingDirectory=root,UseShellExecute=false})){}
            } catch(Exception e){MessageBox.Show(e.Message,"Vigil");}
        }
        void Alert(GuardEvent e)
        {
            if(e.level=="info" || e.level=="skip" || (e.level=="signal" && e.source=="Vigil PE"))return;
            lock(gate)if(latest==null || e.level=="threat" || latest.level!="threat")latest=e;
        }
        void Tick(object sender,EventArgs args)
        {
            if(work.IsCompleted){
                timer.Stop();
                if(work.IsFaulted){
                    Failed=true;
                    MessageBox.Show("Защита остановлена. "+work.Exception.GetBaseException().Message,"Vigil",MessageBoxButtons.OK,MessageBoxIcon.Warning);
                }
                ExitThread();return;
            }
            lock(gate){
                if(latest==null || DateTime.UtcNow<next)return;
                icon.ShowBalloonTip(7000,"Vigil · "+(latest.level=="threat"?"Совпадение SHA-256":"Требуется внимание"),
                    latest.reason+(latest.path==null?"":"\n"+Path.GetFileName(latest.path)),ToolTipIcon.Warning);
                next=DateTime.UtcNow.AddSeconds(12);latest=null;
            }
        }
        protected override void Dispose(bool disposing)
        {
            if(disposing){
                stop.Cancel();timer.Dispose();icon.Visible=false;icon.Dispose();image.Dispose();
                if(work.IsCompleted)stop.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    // Windows Service Control Manager launches this mode under NT AUTHORITY\LocalService.
    // Its single folder is read from the administrator-owned install directory.
    internal sealed class GuardService : ServiceBase
    {
        readonly CancellationTokenSource stop=new CancellationTokenSource();
        Task work;
        public GuardService()
        {
            ServiceName=GuardClient.Service;CanStop=true;CanShutdown=true;AutoLog=false;
        }
        protected override void OnStart(string[] args)
        {
            if(Environment.UserInteractive)throw new InvalidOperationException();
            string root=AppDomain.CurrentDomain.BaseDirectory;
            string folder=File.ReadAllText(Path.Combine(root,"folder.txt")).Trim();
            Storage.Home=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"VigilAV-Service");
            var config=new GuardConfig{folder=folder,processes=false,recovery=false,updates=File.Exists(Path.Combine(root,"enable-updates.txt"))};
            config.Validate();
            Catalog.Current();
            work=Task.Run(()=>Agent.Run(config,stop,e=>{
                if(e.level=="info")return;
                string detail=String.Format("{0} / {1} / {2}\n{3}\n{4}",e.level,e.kind,e.source,e.path,e.reason);
                EventLog.WriteEntry(GuardClient.Service,detail,e.level=="threat" || e.level=="error"?EventLogEntryType.Error:EventLogEntryType.Warning,310);
            },true));
            work.ContinueWith(t=>{
                ExitCode=1;
                try {EventLog.WriteEntry(GuardClient.Service,t.Exception.GetBaseException().Message,EventLogEntryType.Error,311);}
                finally {Stop();}
            },TaskContinuationOptions.OnlyOnFaulted);
        }
        protected override void OnStop()
        {
            stop.Cancel();
            if(work!=null && !work.IsCompleted)try {work.Wait(12000);}catch(AggregateException){}
        }
        protected override void OnShutdown(){OnStop();}
    }
}
