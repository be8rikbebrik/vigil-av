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
            var path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,@"..\artifacts",name+".png");
            using(var file=File.Create(path)) await core.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
        }
        async Task Preview()
        {
            try {
                await Shot("overview","void 0",1184,780);
                string stats=await web.CoreWebView2.ExecuteScriptAsync("JSON.stringify({engine:engine.rules,view:fieldStats(),width:innerWidth,height:innerHeight,x:document.body.scrollWidth,y:document.body.scrollHeight})");
                // README is always exported with isolated demonstration values.
                await Shot("readme","st={active:0,quick:new Date().setHours(10,24,0),enabled:true,live:true,stale:false};refresh()",1184,780);
                await Shot("scanner","go('scan')",1184,780);
                await Shot("journal","go('log')",1024,710);
                await Shot("compact","go('home')",486,840);
                await Shot("warning","st={active:2,enabled:true,live:true,stale:true};refresh()",856,650);
                await Shot("unknown","st={};refresh()",790,620);
                await RefreshData();
                await Shot("options","engines()",1010,690);
                await Shot("small","panel.close();go('home')",865,625);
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
