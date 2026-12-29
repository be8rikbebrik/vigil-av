using System;
using System.Threading;
using System.Diagnostics;
using System.IO;
using System.Linq;
using Vigil;

internal static class Integration
{
    public static void Run(string temp,string file,Action<bool,string> check)
    {
        string root=AppDomain.CurrentDomain.BaseDirectory;
        string folder=Directory.CreateDirectory(Path.Combine(temp,"agent")).FullName;
        GuardClient.Configure(new GuardConfig{folder=folder});
        using(var host=Process.Start(new ProcessStartInfo(Path.Combine(root,"agent-test.exe"),"\""+temp+"\""){UseShellExecute=false,CreateNoWindow=true})){
            try{
                check(SpinWait.SpinUntil(()=>GuardClient.Running() && Storage.Read<GuardState>(GuardClient.State)!=null,15000),"Background guard starts outside the UI process");
                bool locked=false;
                try{GuardClient.Configure(new GuardConfig{folder=folder});}catch(IOException){locked=true;}
                check(locked,"Cross-process guard lease prevents conflicting starts");
                File.WriteAllText(Path.Combine(folder,"note.jpg.js"),"// inert file for watcher test");
                check(SpinWait.SpinUntil(()=>Storage.Read<GuardState>(GuardClient.State).warnings>0,10000),"Separate guard process reports a new file to the UI");
            } finally {GuardClient.RequestStop();host.WaitForExit(32000);}
            check(host.HasExited && host.ExitCode==0 && !GuardClient.Running() && !Storage.Read<GuardState>(GuardClient.State).Alive,"Stop request ends the matching guard session");
        }
        using(var probe=Process.Start(new ProcessStartInfo(Path.Combine(root,"VigilProbe.exe")){UseShellExecute=false,CreateNoWindow=true})){
            check(probe.WaitForExit(8000) && probe.ExitCode==64,"Probe refuses to run outside an AppContainer");
        }
        var result=Isolation.Inspect(file,CancellationToken.None);
        check(result.isolation=="AppContainer" && result.hash==Storage.Digest(File.ReadAllBytes(file)) &&
              result.scanned==3 && result.members==2 && result.warnings==1 && result.details.Single().source=="YARA-X",
              "Restricted worker scans nested bytes using signed rules and one-time pipes");
        check(!Directory.EnumerateDirectories(Storage.Home,"Vigil.Probe.*").Any(),"Temporary scanner bundle removed");
    }
}
