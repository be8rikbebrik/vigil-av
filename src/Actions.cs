using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Vigil
{
    internal partial class Window
    {
        readonly System.Windows.Forms.Timer guardClock=new System.Windows.Forms.Timer{Interval=2200};
        bool acting,polling;
        string service;
        DateTime serviceRead;
        void OpenGuard()
        {
            if(WindowState==FormWindowState.Minimized)WindowState=FormWindowState.Normal;
            Show();Activate();Send("openGuard",true);
        }
        async Task WatchStatus()
        {
            if(polling||closing)return;
            polling=true;
            try{
                var result=await Task.Run(()=>{
                    if(service==null || DateTime.UtcNow>=serviceRead){
                        service=GuardClient.ServiceStatus();serviceRead=DateTime.UtcNow.AddSeconds(15);
                    }
                    var config=GuardClient.Options();
                    var state=Storage.Read<GuardState>(GuardClient.State);
                    bool running=GuardClient.Running();
                    if(state!=null && !String.Equals(config.folder,state.folder,StringComparison.OrdinalIgnoreCase))state=null;
                    return new{config=config,state=state,locked=running,service=service};
                });
                Send("guard",result);
            } catch(Exception e){ Send("guard",new{error=e.Message}); }
            finally{polling=false;}
        }
        async Task VaultStatus()
        {
            var result=await Task.Run(()=>{
                int badQ,badR;
                var q=Vault.List(Vault.Quarantine,out badQ);
                var r=Vault.List(Vault.Recovery,out badR);
                return new {quarantine=q,recovery=r,broken=badQ+badR};
            });
            Send("vault",result);
        }
        bool Confirm(string text)
        {
            return MessageBox.Show(this,text,"Vigil · Подтверждение",MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes;
        }
        static string DisplayPath(string path)
        {
            var b=new StringBuilder();
            foreach(char c in path) {
                if(Char.IsControl(c) || Char.GetUnicodeCategory(c)==System.Globalization.UnicodeCategory.Format)b.Append("[U+"+((int)c).ToString("X4")+"]");
                else b.Append(c);
            }
            return b.ToString();
        }
        void GuardAction(string cmd)
        {
                switch(cmd) {
                    case "guard-start":
                        GuardClient.Start();Notify("Запускаю защиту. Статус обновится после ответа агента.");return;
                    case "guard-stop":
                        GuardClient.RequestStop();Notify("Запрос на остановку отправлен.");return;
                    case "guard-ack":
                        if(Confirm("Убедитесь, что массовые изменения прекратились. Разрешить создание копий при следующем запуске?"))GuardClient.Acknowledge();
                        return;
                }
                var cfg=GuardClient.Options();
                switch(cmd){
                    case "guard-folder":
                        using(var choose=new FolderBrowserDialog{Description="Выберите папку для фоновой проверки",ShowNewFolderButton=false}){
                            if(choose.ShowDialog(this)!=DialogResult.OK)return;
                            if(!String.Equals(cfg.folder,choose.SelectedPath,StringComparison.OrdinalIgnoreCase)){
                                cfg.quarantine=false;cfg.recovery=false;
                            }
                            cfg.folder=choose.SelectedPath;
                        }
                        break;
                    case "guard-processes":cfg.processes=!cfg.processes;break;
                    case "guard-updates":cfg.updates=!cfg.updates;break;
                    case "guard-recovery":cfg.recovery=!cfg.recovery;break;
                    case "guard-quarantine":
                        if(!cfg.quarantine && !Confirm("Разрешить автоматический карантин в папке и её подпапках?\n\n"+
                            DisplayPath(cfg.folder)+"\n\nПри полном совпадении SHA-256 с записью вредоносного файла в подписанной базе Vigil переместит оригинал в зашифрованное хранилище. Это относится и к файлам, которые уже лежат в папке. Возможны ошибочные совпадения базы."))return;
                        cfg.quarantine=!cfg.quarantine;break;
                    default: return;
                }
                GuardClient.Configure(cfg);

        }
        async Task StoreAction(string[] parts)
        {
            if(parts.Length!=3)return;
            if(parts[0]=="quarantine"){
                int index;
                if(!int.TryParse(parts[1],out index) || index<0 || index>=history.Count || !Storage.IsHash(parts[2]))return;
                var r=history[index];
                if(r.hash!=parts[2] || (r.kind!="file" && r.kind!="sandbox") || r.state=="error" || r.state=="cancel" ||
                   r.hashOnly>0 || r.scanned==0 || !File.Exists(r.target))throw new IOException("Повторите проверку отдельного файла.");
                string reason=r.threats>0?"Совпадение SHA-256":r.warnings>0?"Предупреждение":r.signals>0?"Сигнал модели":"Ручной выбор";
                if(!Confirm("Переместить именно этот файл в зашифрованный карантин?\n\n"+DisplayPath(r.target)+
                    "\n\nSHA-256  "+r.hash+"\n\nПосле проверки копии оригинал будет удалён с прежнего места. Восстановление доступно только в текущем профиле Windows."))return;
                await Task.Run(()=>Vault.Isolate(r.target,r.hash,reason));
                Notify("Файл перемещён в карантин.");
                Send("openVault",Vault.Quarantine);
            } else {
                string kind=parts[1],id=parts[2];
                var item=Vault.Metadata(kind,id);
                if(parts[0]=="restore"){
                    bool isolated=kind==Vault.Quarantine;
                    if(isolated && !Confirm("Файл из карантина может быть опасен. Сохранить его копию без запуска?\n\n"+DisplayPath(item.path)+
                        "\n\nСохраните окончание .restored, чтобы снизить риск случайного открытия."))return;
                    using(var save=new SaveFileDialog {Title="Сохранить отдельную копию",RestoreDirectory=true,
                        FileName=DisplayPath(Path.GetFileName(item.path))+(isolated?".restored":""),AddExtension=false,OverwritePrompt=false,
                        CheckPathExists=true,Filter="Все файлы|*.*"}){
                        if(save.ShowDialog(this)!=DialogResult.OK)return;
                        var dest=save.FileName;
                        await Task.Run(()=>Vault.Restore(kind,id,dest));
                        Notify("Файл восстановлен. Зашифрованная копия осталась в хранилище.");
                    }
                } else if(parts[0]=="forget") {
                    if(!Confirm("Безвозвратно удалить эту зашифрованную копию из Vigil?\n\n"+DisplayPath(item.path)+"\n\nПроверьте, остались ли у вас другие копии."))return;
                    using(GuardClient.Lease())Vault.Forget(kind,id);
                    Notify("Копия удалена из хранилища.");
                }
            }
            await VaultStatus();
        }
        async Task RestoreAll()
        {
            string dir;
            using(var pick=new FolderBrowserDialog{Description="Выберите место для новой папки с документами",ShowNewFolderButton=true}){
                if(pick.ShowDialog(this)!=DialogResult.OK)return;
                dir=pick.SelectedPath;
            }
            if(GuardClient.Running() && Storage.Within(GuardClient.Options().folder,dir))
                throw new IOException("Выберите место вне папки активного наблюдения.");
            if(!Confirm("Создать в выбранном месте новую папку с незашифрованными копиями документов? Файлы карантина останутся в хранилище.\n\n"+DisplayPath(dir)))return;
            acting=true;
            cancel=new CancellationTokenSource();
            Send("recovering",null);
            try{
                var summary=await Task.Run(()=>Vault.RestoreDocuments(dir,cancel.Token,(count,total)=>
                    Dispatch(()=>Send("recoverCount",new{count=count,total=total}))));
                Send("recovered",summary);
            } catch(Exception e){Send("recovered",new{error=e.Message});}
            finally {acting=false;cancel.Dispose();cancel=null;}
        }
        async Task Sandbox()
        {
            string path;
            using(var open=new OpenFileDialog{Title="Анализ в AppContainer",Multiselect=false,DereferenceLinks=false,RestoreDirectory=true}){
                if(open.ShowDialog(this)!=DialogResult.OK)return;
                path=open.FileName;
            }
            Start("sandbox");cancel=new CancellationTokenSource();
            Report r;
            try {r=await Task.Run(()=>Isolation.Inspect(path,cancel.Token));}
            catch(Exception e){
                r=new Report{kind="sandbox",target=path,state=cancel.IsCancellationRequested?"cancel":"error",time=DateTime.Now.ToString("o"),
                    note=cancel.IsCancellationRequested?"Проверка отменена.":"Изолированная проверка не завершена. "+e.Message};
            } finally {End();}
            Remember(r);
        }
        async Task<bool> Specialized(string cmd)
        {
            if(String.IsNullOrEmpty(cmd) || cmd.Length>180)return true;
            if(cmd=="sandbox"){await Sandbox();return true;}
            if(cmd=="recover-all"){await RestoreAll();return true;}
            if(cmd.StartsWith("review/",StringComparison.Ordinal)){
                var state=Storage.Read<GuardState>(GuardClient.State);
                var evt=state==null?null:state.events.FirstOrDefault(e=>e.utc==cmd.Substring(7));
                if(evt==null || !File.Exists(evt.path))throw new IOException("Файл недоступен. Выберите его в сканере.");
                await Local(new[]{evt.path},"file");return true;
            }
            if(cmd!="update" && !cmd.StartsWith("guard-",StringComparison.Ordinal) && !cmd.StartsWith("quarantine/",StringComparison.Ordinal) &&
                !cmd.StartsWith("restore/",StringComparison.Ordinal) && !cmd.StartsWith("forget/",StringComparison.Ordinal))return false;
            acting=true;Send("acting",cmd);
            try {
                if(cmd=="update") {
                    bool changed=await Task.Run(()=>Catalog.Update());
                    await CheckEngine();
                    Notify(changed?"Новая подписанная база установлена.":"Установлена последняя версия базы.");
                } else if(cmd.StartsWith("guard-",StringComparison.Ordinal)) {GuardAction(cmd);await WatchStatus();}
                else await StoreAction(cmd.Split('/'));
            } finally {acting=false;Send("acting","");}
            return true;
        }
    }
}
