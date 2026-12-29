using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Diagnostics;
using System.Web.Script.Serialization;

namespace Vigil
{
    // Fixed-purpose worker. No file names, commands, executable samples or paths accepted.
    // The parent transmits one bounded byte sequence only after checking the child token.
    internal static class Probe
    {
        public static int Main(string[] args)
        {
            if(args.Length!=0 || !Isolation.Restricted(Process.GetCurrentProcess().Handle,null))return 64;
            Storage.Home=AppDomain.CurrentDomain.BaseDirectory;
            try {
                byte[] sample;
                using(var input=new BinaryReader(Console.OpenStandardInput())){
                    int length=input.ReadInt32();
                    if(length<1 || length>Scanner.Limit)return 64;
                    sample=input.ReadBytes(length);
                    if(sample.Length!=length)return 3;
                }
                var r=new Report{kind="sandbox",target="sample"};
                try {
                    using(var d=new Detection(r,CancellationToken.None))d.Scan(sample,sample.Length,r.target,true);
                } finally { Array.Clear(sample,0,sample.Length); }
                Send(r);return 0;
            } catch(Exception e) {
                Send(new Report{kind="sandbox",state="error",note=e.GetType().Name+" · "+e.Message});
                return 3;
            }
        }
        static void Send(Report r)
        {
            byte[] data=Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(r));
            using(var output=new BinaryWriter(Console.OpenStandardOutput())){output.Write(data.Length);output.Write(data);output.Flush();}
        }
    }
}
