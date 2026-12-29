using System;
using System.IO;
using System.Threading;
using Vigil;
internal static class AgentHostTest
{
    static int Main(string[] args)
    {
        if(args.Length!=1 || !Path.GetFileName(args[0]).StartsWith("VigilTest-"))return 64;
        Storage.Home=Path.Combine(args[0],"profile");
        Detection.DirectoryPath=Path.Combine(args[0],"rules");
        using(var stop=new CancellationTokenSource(30000)){
            Agent.Run(GuardClient.Options(),stop,e=>{},false);
        }
        return 0;
    }
}
