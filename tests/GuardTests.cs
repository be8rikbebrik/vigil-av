using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Vigil;
internal static class GuardTests
{
    static bool Until(Func<bool> condition,Task work)
    {
        bool ok=SpinWait.SpinUntil(()=>condition() || work.IsCompleted,20000);
        if(work.IsFaulted)throw work.Exception.GetBaseException();
        return ok && condition();
    }
    public static void Run(string temp,string rules,Action<bool,string> check)
    {
        var before=new ProcessWatch.Counters{writes=100,writeBytes=512};
        var fast=new ProcessWatch.Counters{writes=500,writeBytes=16*1024*1024};
        check(ProcessWatch.Burst(before,fast,2) && !ProcessWatch.Burst(fast,before,2) && !ProcessWatch.Burst(before,fast,60),"Process counter deltas, time windows and restart handling");
        var window=new ActivityWindow();
        DateTime time=DateTime.UtcNow;
        bool hit=false;
        for(int i=0;i<50;i++)hit|=window.Record("same.docx",time);
        for(int i=0;i<12;i++)hit|=window.Record(i+".txt",time.AddSeconds(12*i));
        check(!hit,"Repeated saves and slow edits are not a mass change");
        var monitored=Directory.CreateDirectory(Path.Combine(temp,"monitored")).FullName;
        var nested=Directory.CreateDirectory(Path.Combine(monitored,"sub")).FullName;
        var seeds=Enumerable.Range(0,12).Select(i=>Path.Combine(nested, i+".txt")).ToArray();
        foreach(var file in seeds) File.WriteAllText(file,"original "+file);
        string local=Path.Combine(rules,"local.sha256");
        var mark=System.Text.Encoding.UTF8.GetBytes("only a harmless local check");
        File.WriteAllText(local,Storage.Digest(mark));
        var config=new GuardConfig{folder=monitored,recovery=true,processes=true};
        var fixture=new Catalog();
        string digest=Storage.Digest(mark);
        fixture.entries.Add(digest,new Indicator{source="ESET",label="test"});
        var report=new Report{kind="watch",target=seeds[0],hash=digest,state="threat",scanned=1};
        report.Add(seeds[0],"threat","inert eligibility fixture","ESET",digest);
        check(!Guard.Eligible(fixture,report,config),"Automatic quarantine defaults off");
        config.quarantine=true;
        check(Guard.Eligible(fixture,report,config) && !Guard.Eligible(Catalog.Current(),report,config),"Automatic action requires a verified whole-file indicator");
        report.details[0].path+=" › inner";
        check(!Guard.Eligible(fixture,report,config),"Inner archive alert cannot authorize a move");
        report.details[0].path=report.target;
        fixture.entries[digest]=new Indicator{source="LOLDrivers",label="vulnerable"};
        check(!Guard.Eligible(fixture,report,config),"Vulnerable driver cannot authorize a move");
        var guard=new Guard(config,null);
        var cts=new CancellationTokenSource();
        var work=Task.Run(()=>guard.Run(cts.Token,s=>Storage.Write("test-guard.bin",s),e=>{}));
        try {
            check(Until(()=>guard.View().copies==12 && !guard.View().initializing,work),"Real watcher creates 12 baseline copies");
            check(guard.View().observed>0,"Live process sampling with limited query access");
            var target=Path.Combine(nested,"new.txt");
            var pending=Path.Combine(nested,"new.part");
            File.WriteAllBytes(pending,mark);
            File.Move(pending,target);
            check(Until(()=>guard.View().threats>0,work) && guard.View().events.Any(e=>e.source=="local.sha256" && e.path==target) &&
                  File.Exists(target) && guard.View().copies==12 && guard.View().isolated==0,"Local hash inside nested directory never triggers automatic quarantine");
            var busy=Path.Combine(nested,"busy.txt");
            using(var file=File.Open(busy,FileMode.Create,FileAccess.Write,FileShare.None)){
                var content=new byte[]{70,71,72};file.Write(content,0,content.Length);file.Flush();
                Thread.Sleep(1250);
            }
            check(Until(()=>guard.View().copies==13,work),"Transient file locks are retried");
            foreach(string seed in seeds)File.WriteAllText(seed,"edited benign fixture");
            check(Until(()=>guard.View().frozen && guard.View().events.Any(e=>e.kind=="burst"),work),"Mass document changes pause new snapshots");
            var restore=Path.Combine(temp,"restored-seed.txt");
            int bad;var first=Vault.List(Vault.Recovery,out bad).Single(x=>x.path==seeds[0]);
            Vault.Restore(Vault.Recovery,first.id,restore);
            check(File.ReadAllText(restore)=="original "+seeds[0] && guard.View().copies==13,"Baseline survives overwrite burst");
            check(Until(()=>Storage.Read<GuardState>("test-guard.bin").frozen,work) && Storage.Read<GuardState>("test-guard.bin").Alive,"Encrypted heartbeat reports the incident");
        } finally {cts.Cancel();work.Wait(10000);cts.Dispose();File.Delete(local);}
        var prior=Storage.Read<GuardState>("test-guard.bin");
        check(work.IsCompleted && !prior.Alive && new Guard(config,prior).View().frozen,"Stopped guard is visible, freeze persists across restarts");
    }
}
