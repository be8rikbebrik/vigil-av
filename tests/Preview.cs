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
                await Shot("scanner","go('scan')",1184,780);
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
