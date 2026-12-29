using System;
using System.IO;
using System.Threading.Tasks;
using Microsoft.Web.WebView2.Core;
using System.Drawing;
namespace Vigil
{
    internal partial class Window
    {
        async Task Shot(string name,string code,int width,int height)
        {
            ClientSize=new Size(width,height);
            var core=web.CoreWebView2;
            await core.ExecuteScriptAsync(code);
            await Task.Delay(750);
            var layout=await core.ExecuteScriptAsync("(()=>{const a=document.querySelector('nav').getBoundingClientRect();const brand=document.querySelector('.brand').getBoundingClientRect();const opt=document.querySelector('.tools').getBoundingClientRect();return document.body.scrollWidth<=innerWidth && a.x>=0 && a.right<=innerWidth && (a.top>=brand.bottom || (a.left>=brand.right && a.right<=opt.left));})()");
            if(layout!="true")throw new Exception("View overflow: "+name);
            var path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,@"..\artifacts",name+".png");
            using(var file=File.Create(path)) await core.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
        }
        async Task LiveDemo()
        {
            string temp=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),"VigilPreview-"+Guid.NewGuid().ToString("N"))).FullName;
            Storage.Home=Path.Combine(temp,"profile");
            string root=Directory.CreateDirectory(Path.Combine(temp,"Downloads")).FullName;
            try{
                var opt=new GuardConfig{folder=root,recovery=true};
                var engine=new Guard(opt,null);
                var file=Path.Combine(root,"report.pdf.js");
                File.WriteAllText(file,"// benign preview");
                File.WriteAllText(Path.Combine(root,"Памятка.txt"),"Test data");
                using(var stop=new System.Threading.CancellationTokenSource(25000)){
                    var work=Task.Run(()=>engine.Run(stop.Token,state=>{},e=>{}));
                    try{
                        for(int i=0;i<80 && !work.IsCompleted && (engine.View().copies<1 || engine.View().initializing);i++)await Task.Delay(100);
                        var status=engine.View();
                        if(!status.Alive || status.copies!=1 || status.warnings!=1)throw new IOException("Demo guard was not active.");
                        status.folder=@"C:\Users\Public\Downloads";
                        status.last=Path.GetFileName(status.last);
                        foreach(var evt in status.events)evt.path=Path.GetFileName(evt.path);
                        Send("guard",new{config=new GuardConfig{folder=status.folder,recovery=true},state=status,locked=true,service="absent"});
                        await Shot("guard-live","go('guard')",1090,742);
                        await Shot("guard-events","showEvents()",942,700);
                    }finally{stop.Cancel();}
                    await work;
                }
                Vault.Isolate(file,Storage.Digest(File.ReadAllBytes(file)),"Проверка карантина");
                int bad;
                var q=Vault.List(Vault.Quarantine,out bad);
                var r=Vault.List(Vault.Recovery,out bad);
                foreach(var f in q)f.path=Path.GetFileName(f.path);
                foreach(var f in r)f.path=Path.GetFileName(f.path);
                Send("vault",new{quarantine=q,recovery=r,broken=bad});
                await Shot("vault-live","go('vault')",1140,770);
                await Shot("restore","selectShelf('recovery');storedDetail(shelf.recovery[0])",1010,690);
                await web.CoreWebView2.ExecuteScriptAsync("panel.close();filter='all';selectShelf('quarantine');go('home')");
            }finally{
                Storage.Home=data;
                if(Path.GetDirectoryName(temp).Equals(Path.GetTempPath().TrimEnd('\\'),StringComparison.OrdinalIgnoreCase) && Path.GetFileName(temp).StartsWith("VigilPreview-"))Directory.Delete(temp,true);
            }
        }
        async Task Preview()
        {
            try {
                var opt=new GuardConfig{folder=@"C:\Users\Public\Downloads",processes=true};
                Send("guard",new{config=opt,state=(GuardState)null,locked=false,service="absent"});
                Send("vault",new{quarantine=new StoredFile[0],recovery=new StoredFile[0],broken=0});
                await Shot("overview","void 0",1184,780);
                string stats=await web.CoreWebView2.ExecuteScriptAsync("JSON.stringify({engine:engine.rules,view:fieldStats(),width:innerWidth,height:innerHeight,x:document.body.scrollWidth,y:document.body.scrollHeight})");
                await Shot("scanner","go('scan')",1184,780);
                await Shot("guard","go('guard')",1184,780);
                await Shot("guard-small","void 0",486,865);
                await Shot("vault","go('vault')",1184,780);
                await Shot("vault-small","void 0",462,818);
                await Shot("journal","go('log')",1024,710);
                await Shot("compact","go('home')",486,840);
                var fixture=Path.Combine(data,"example.pdf.js");
                File.WriteAllText(fixture,"// Vigil harmless test file");
                var review=Scanner.Run(new[]{fixture},"file",System.Threading.CancellationToken.None,delegate{});
                if(review.threats!=0 || review.warnings!=1) throw new Exception("Unexpected fixture verdict.");
                review.target=review.details[0].path=Path.GetFileName(fixture);
                Send("history",new[]{review});
                await Shot("warning","void 0",856,650);
                await Shot("report","result(logs[0])",1010,690);
                await Shot("unknown","panel.close();window.savedEngine=engine;engine={error:'Unavailable'};refresh()",790,620);
                await web.CoreWebView2.ExecuteScriptAsync("engine=savedEngine;logs=[];refresh()");
                await Shot("options","engines()",1010,690);
                await Shot("small","panel.close();go('home')",865,625);
                await Shot("medium","go('guard')",950,710);
                await Shot("min","go('vault')",435,555);
                await Shot("sandbox","go('scan');launch('sandbox')",1000,685);
                await web.CoreWebView2.ExecuteScriptAsync("panel.close()");
                await LiveDemo();
                await web.CoreWebView2.ExecuteScriptAsync("window.startMark=performance.now();window.initialFrames=fieldStats().frames;");
                await Task.Delay(2000);
                stats+=await web.CoreWebView2.ExecuteScriptAsync("JSON.stringify({delta:fieldStats().frames-initialFrames,ms:performance.now()-startMark})");
                var check=await web.CoreWebView2.ExecuteScriptAsync("(()=>{ if(!engine.rules || !fieldStats().frames || document.body.scrollWidth>innerWidth)return false;go('scan'); if(document.getElementById('scan').hidden)return false;launch('quick');if(!panel.open)return false;panel.close();go('log');journal();go('home');settings();if(!panel.open)return false;panel.close();return true;})()");
                if(check!="true") throw new Exception("View state test failed.");
                File.WriteAllText(Path.Combine(data,"stats.txt"),stats);
                Close();
            } catch(Exception e) { File.WriteAllText(Path.Combine(data,"failed.txt"),e.ToString()); Environment.Exit(1); }
        }
    }
}
