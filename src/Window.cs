using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Web.WebView2.Core;

[assembly: AssemblyTitle("Vigil")]
[assembly: AssemblyVersion("0.3.0.0")]
namespace Vigil
{
    internal partial class Window : Form
    {
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h,int a,ref int value,int length);
        [STAThread] static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
#if PREVIEW
            Application.Run(new Window());
#else
            bool fresh;
            using(var ready=new EventWaitHandle(false,EventResetMode.AutoReset,GuardClient.Activation,out fresh)){
                if(!fresh){ready.Set();return;}
                var win=new Window{guardFirst=args.Length==1 && args[0]=="--guard"};
                var reg=ThreadPool.RegisterWaitForSingleObject(ready,(o,t)=>win.Dispatch(win.OpenGuard),null,-1,false);
                try { Application.Run(win); } finally { reg.Unregister(null); }
            }
#endif
        }
        readonly WebView2 web=new WebView2();
        readonly JavaScriptSerializer json=new JavaScriptSerializer {MaxJsonLength=16777216};
        readonly string data=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"VigilAV");
        string Log { get { return Path.Combine(data,"journal-local.bin"); } }
        List<Report> history=new List<Report>();
        bool storeOK=true, closing, busy;
        CancellationTokenSource cancel;
#if !PREVIEW
        bool guardFirst=false;
#endif
        public Window()
        {
            Text="Vigil 0.3.0";
            Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition=FormStartPosition.CenterScreen;
            BackColor=Color.Black;
            var bounds=Screen.FromPoint(Cursor.Position).WorkingArea;
            float scale;
            using (var g=Graphics.FromHwnd(IntPtr.Zero)) scale=g.DpiX/96f;
            MinimumSize=new Size((int)(450*scale),(int)(510*scale));
            Size=new Size(Math.Min((int)(1200*scale),bounds.Width-36),Math.Min((int)(820*scale),bounds.Height-34));
            web.Dock=DockStyle.Fill;
            web.DefaultBackgroundColor=Color.Black;
            Controls.Add(web);
            int dark=1, black=0;
            DwmSetWindowAttribute(Handle,20,ref dark,4);
            DwmSetWindowAttribute(Handle,35,ref black,4);
#if PREVIEW
            data=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"preview-data");
            Detection.DirectoryPath=Path.GetFullPath(Path.Combine(data,@"..\..\dist\0.3.0\rules"));
            ShowInTaskbar=false;
            StartPosition=FormStartPosition.Manual;
            Location=new Point(-16000,-16000);
#endif
            Storage.Home=data;
            Shown+=Initialize;
            FormClosing+=(o,e)=>{
                if(acting){ Notify("Дождитесь завершения операции."); e.Cancel=true;return; }
                if (busy && MessageBox.Show(this,"Проверка Vigil прервётся. Выйти?","Vigil",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes) { e.Cancel=true; return; }
                closing=true;
                if(cancel!=null) cancel.Cancel();
                guardClock.Stop();
            };
        }
        async void Initialize(object sender,EventArgs args)
        {
            try {
                Directory.CreateDirectory(data);
                try { history=Journal.Load(Log); } catch { storeOK=false; }
                var env=await CoreWebView2Environment.CreateAsync(null,Path.Combine(data,"WebView"));
                await web.EnsureCoreWebView2Async(env);
                var core=web.CoreWebView2;
                var s=core.Settings;
                s.AreDefaultContextMenusEnabled=false; s.AreDevToolsEnabled=false;
                s.AreBrowserAcceleratorKeysEnabled=false; s.AreHostObjectsAllowed=false;
                s.IsZoomControlEnabled=false; s.IsStatusBarEnabled=false;
                s.IsPasswordAutosaveEnabled=false; s.IsGeneralAutofillEnabled=false;
                core.NewWindowRequested+=(o,e)=>e.Handled=true;
                core.PermissionRequested+=(o,e)=>e.State=CoreWebView2PermissionState.Deny;
                core.DownloadStarting+=(o,e)=>e.Cancel=true;
#if PREVIEW
                Action<string> trace=msg=>File.AppendAllText(Path.Combine(data,"preview.log"),msg+"\n");
                core.NavigationStarting+=(o,e)=>trace("start: "+e.Uri.Substring(0,Math.Min(45,e.Uri.Length)));
                core.NavigationCompleted+=async (o,e)=>trace("complete: "+e.IsSuccess+" "+e.WebErrorStatus+" "+await core.ExecuteScriptAsync("JSON.stringify([location.href.slice(0,60),document.title, typeof send, typeof startField])"));
                core.WebMessageReceived+=(o,e)=>trace("msg: "+e.Source.Substring(0,Math.Min(45,e.Source.Length))+" "+e.WebMessageAsJson);
                var timeout=new System.Windows.Forms.Timer(){Interval=52000};
                timeout.Tick+=delegate { trace("timeout");Environment.Exit(1); };
                timeout.Start();
#endif
                bool first=true;
                core.NavigationStarting+=(o,e)=>{ if(!first || !(e.Uri=="about:blank" || e.Uri.StartsWith("data:text/html;charset=utf-8;base64,",StringComparison.Ordinal))) e.Cancel=true; first=false; };
                core.WebMessageReceived+=Message;
                using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("view"))
                using(var reader=new StreamReader(stream)) core.NavigateToString(reader.ReadToEnd());
            } catch(Exception e) {
#if PREVIEW
                File.WriteAllText(Path.Combine(data,"failed.txt"),e.ToString()); Environment.Exit(1);
#else
                MessageBox.Show("Не удалось открыть интерфейс. Проверьте WebView2 Runtime и файлы приложения.\n"+e.Message,"Vigil");
                Close();
#endif
            }
        }
        void Send(string type,object value)
        {
            if(!closing && !IsDisposed && web.CoreWebView2!=null)
                web.CoreWebView2.PostWebMessageAsJson(json.Serialize(new {type=type, data=value}));
        }
        void Notify(string msg) { Send("notice",msg); }
        async Task CheckEngine()
        {
            try {
                var report=new Report();
                await Task.Run(()=>{using(var d=new Detection(report,CancellationToken.None)){}});
                Send("engine",report);
            } catch(Exception e) { Send("engine",new {error=e.Message}); }
        }
        void Remember(Report r)
        {
            if(closing) return;
            history.Insert(0,r);
            if(history.Count>60) history.RemoveRange(60,history.Count-60);
            if(storeOK) try { Journal.Save(Log,history); } catch { storeOK=false; }
            Send("history",history);
            Send("result",r);
            if(!storeOK) Notify("Журнал доступен только в этом окне. Не удалось сохранить данные.");
        }
        void Dispatch(Action callback)
        {
            if(closing || IsDisposed) return;
            try { BeginInvoke(callback); } catch(InvalidOperationException) {}
        }
        void Start(string kind)
        {
            busy=true;
            Send("start",kind);
        }
        void End()
        {
            busy=false;
            if(cancel!=null) { cancel.Dispose(); cancel=null; }
        }
        async Task Local(string[] paths,string kind)
        {
            if(paths.Length==0) return;
            if(kind!="drivers" && paths.Length>256) { Notify("Выберите до 256 объектов или укажите папку."); return; }
            Start(kind);
            cancel=new CancellationTokenSource();
            Report r;
            try {
                r=await Task.Run(()=>Scanner.Run(paths,kind,cancel.Token,(count,skip,path)=>
                    Dispatch(()=>Send("progress",new {count=count,skip=skip,path=path}))));
            } finally { End(); }
            Remember(r);
        }
        async void Message(object sender,CoreWebView2WebMessageReceivedEventArgs e)
        {
            if(closing || e.Source!="about:blank") return;
            try {
                string cmd=e.TryGetWebMessageAsString();
                switch(cmd) {
                    case "ready":
                        Send("history",history);
                        if(!storeOK) Notify("Не удалось прочитать локальный журнал. Исходный файл сохранён.");
                        await CheckEngine();
#if PREVIEW
                        await Preview();
#else
                        await WatchStatus();
                        guardClock.Tick+=async (o,t)=>await WatchStatus();
                        guardClock.Start();
                        if(guardFirst)OpenGuard();
#endif
                        return;
#if PREVIEW
                    default: return;
#else
                    case "reload": await CheckEngine(); return;
                    case "guard-status": await WatchStatus(); return;
                    case "vault-list": await VaultStatus(); return;
                    case "cancel": if(cancel!=null) cancel.Cancel(); return;
                    case "export":
                        using(var save=new SaveFileDialog { Filter="Отчёт JSON|*.json",FileName="vigil-report.json",OverwritePrompt=true,AddExtension=true }) {
                            if(save.ShowDialog(this)==DialogResult.OK) {
                                if(!save.FileName.EndsWith(".json",StringComparison.OrdinalIgnoreCase)) { Notify("Укажите расширение .json"); return; }
                                File.WriteAllText(save.FileName,json.Serialize(history)); Notify("Отчёт сохранён");
                            }
                        } return;
                }
                if(busy || acting) { Notify("Дождитесь окончания текущей проверки."); return; }
                if(await Specialized(cmd))return;
                switch(cmd) {
                    case "quick":
                        var folders=new[]{GuardClient.Downloads(),
                            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)}
                            .Where(x=>!String.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                        await Local(folders,cmd);
                        break;
                    case "full":
                        var roots=DriveInfo.GetDrives().Where(d=>d.DriveType==DriveType.Fixed && d.IsReady)
                            .Select(d=>d.RootDirectory.FullName).ToArray();
                        if(roots.Length==0) Notify("Нет доступных локальных дисков.");
                        else await Local(roots,cmd);
                        break;
                    case "drivers":
                        var drivers=Path.Combine(Environment.SystemDirectory,"drivers");
                        var sys=await Task.Run(()=>Directory.GetFiles(drivers,"*.sys",SearchOption.TopDirectoryOnly));
                        if(sys.Length==0) Notify("Нет доступных файлов драйверов.");
                        else if(!busy) await Local(sys,"drivers");
                        break;
                    case "file":
                        using(var open=new OpenFileDialog{Title="Выберите файлы",Multiselect=true,DereferenceLinks=false,RestoreDirectory=true}) {
                            if(open.ShowDialog(this)!=DialogResult.OK) return;
                            await Local(open.FileNames,"file");
                        } break;
                    case "folder":
                        using(var choose=new FolderBrowserDialog{Description="Выберите папку для проверки Vigil",ShowNewFolderButton=false}) {
                            if(choose.ShowDialog(this)==DialogResult.OK) await Local(new[]{choose.SelectedPath},"folder");
                        } break;
                    case "drop":
                        var paths=e.AdditionalObjects.OfType<CoreWebView2File>().Select(x=>x.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                        if(paths.Length==0) Notify("Не удалось получить файлы. Используйте кнопку выбора.");
                        else await Local(paths,"file");
                        break;
#endif
                }
            } catch(Exception ex) { Notify("Не удалось выполнить действие. "+ex.Message); }
        }
    }
}
