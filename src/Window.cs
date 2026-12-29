using System;
using System.Collections.Generic;
using System.Drawing;
using System.Diagnostics;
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
[assembly: AssemblyVersion("0.1.0.0")]
namespace Vigil
{
    internal partial class Window : Form
    {
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h,int a,ref int value,int length);
        [STAThread] static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new Window());
        }
        readonly WebView2 web=new WebView2();
        readonly JavaScriptSerializer json=new JavaScriptSerializer {MaxJsonLength=16777216};
        readonly string data=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"VigilAV");
        string Log { get { return Path.Combine(data,"journal.bin"); } }
        List<Report> history=new List<Report>();
        bool loading, storeOK=true, closing, busy, cancelling;
        string job;
        CancellationTokenSource cancel;
        DownloadMonitor monitor;
        public Window()
        {
            Text="Vigil";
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
            Detection.DirectoryPath=Path.GetFullPath(Path.Combine(data,@"..\..\dist\rules"));
            ShowInTaskbar=false;
            StartPosition=FormStartPosition.Manual;
            Location=new Point(-16000,-16000);
#endif
            Shown+=Initialize;
            FormClosing+=(o,e)=>{
                if (busy && MessageBox.Show(this,"Локальная проверка прервётся. Задание Defender может продолжиться в Windows. Выйти?","Vigil",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes) { e.Cancel=true; return; }
                closing=true;
                if(cancel!=null) cancel.Cancel();
                if(monitor!=null) monitor.Dispose();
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
                var timeout=new System.Windows.Forms.Timer(){Interval=24000};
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
        async Task RefreshData()
        {
            if(loading) return;
            loading=true;
            try { Send("status",await Task.Run(()=>Status.Read())); }
            finally { loading=false; }
        }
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
            Send(r.kind=="watch"?"watched":"result",r);
            if(!storeOK) Notify("Журнал доступен только в этом окне. Не удалось сохранить данные.");
        }
        void Dispatch(Action callback)
        {
            if(closing || IsDisposed) return;
            try { BeginInvoke(callback); } catch(InvalidOperationException) {}
        }
        void ToggleWatch()
        {
            if(monitor!=null) { monitor.Dispose(); monitor=null; }
            else {
                monitor=new DownloadMonitor(DownloadMonitor.Downloads(),
                    r=>Dispatch(()=>Remember(r)),()=>Dispatch(()=>{
                        if(monitor!=null) { monitor.Dispose(); monitor=null; }
                        Send("watch",false);
                        Notify("Мониторинг прерван. Проверьте загрузки вручную.");
                    }));
            }
            Send("watch",monitor!=null);
        }
        void Start(string kind)
        {
            busy=true; job=kind; cancelling=false;
            Send("start",kind);
        }
        void End()
        {
            busy=false; job=null;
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
        async Task SystemJob(string kind,string target)
        {
            Start(kind);
            var sw=Stopwatch.StartNew();
            var r=new Report{kind=kind,target=target??"Microsoft Defender"};
            try {
                int code=await Task.Run(()=>Defender.Run(kind,target));
                if(cancelling) { r.state="cancel"; r.note="Отправлен запрос остановки. Итог уточните в журнале Windows."; }
                else if(code!=0) { r.state="error"; r.note=Defender.Error(code); }
                else r.note=kind=="update" ? "Defender завершил проверку обновлений." :
                    "Defender завершил проверку. Угроз не найдено или они обработаны автоматически. Подробности доступны в журнале Windows.";
            } catch(Exception e) { r.state="error"; r.note=e.Message; }
            finally { End(); }
            r.Finish(sw);
            Remember(r);
            await RefreshData();
        }
        async Task CancelJob()
        {
            if(!busy || cancelling) return;
            if(cancel!=null) { cancel.Cancel(); return; }
            if(job!="quick" && job!="full") return;
            cancelling=true;
            if(await Task.Run(()=>Defender.Run("cancel"))!=0 && busy) {
                cancelling=false; Notify("Defender не подтвердил остановку. Проверьте состояние в Windows.");
            }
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
                        await Task.WhenAll(RefreshData(),CheckEngine());
#if PREVIEW
                        await Preview();
#endif
                        return;
#if PREVIEW
                    default: return;
#else
                    case "refresh": await RefreshData(); return;
                    case "health": Process.Start(new ProcessStartInfo("windowsdefender://threat/"){UseShellExecute=true}); return;
                    case "quarantine": Process.Start(new ProcessStartInfo("windowsdefender://history/"){UseShellExecute=true}); return;
                    case "watch": ToggleWatch(); return;
                    case "cancel": await CancelJob(); return;
                    case "export":
                        using(var save=new SaveFileDialog { Filter="Отчёт JSON|*.json",FileName="vigil-report.json",OverwritePrompt=true,AddExtension=true }) {
                            if(save.ShowDialog(this)==DialogResult.OK) {
                                if(!save.FileName.EndsWith(".json",StringComparison.OrdinalIgnoreCase)) { Notify("Укажите расширение .json"); return; }
                                File.WriteAllText(save.FileName,json.Serialize(history)); Notify("Отчёт сохранён");
                            }
                        } return;
                }
                if(busy) { Notify("Дождитесь окончания текущей проверки."); return; }
                switch(cmd) {
                    case "quick": case "full": case "update": await SystemJob(cmd,null); break;
                    case "drivers":
                        var drivers=Path.Combine(Environment.SystemDirectory,"drivers");
                        var sys=await Task.Run(()=>Directory.GetFiles(drivers,"*.sys",SearchOption.TopDirectoryOnly));
                        if(sys.Length==0) Notify("Нет доступных файлов драйверов.");
                        else if(!busy) await Local(sys,"drivers");
                        break;
                    case "file": case "deep":
                        using(var open=new OpenFileDialog{Title="Выберите файлы",Multiselect=cmd=="file",DereferenceLinks=false,RestoreDirectory=true}) {
                            if(open.ShowDialog(this)!=DialogResult.OK) return;
                            if(cmd=="deep") await SystemJob(cmd,open.FileName);
                            else await Local(open.FileNames,"file");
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
