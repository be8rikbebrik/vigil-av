using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
namespace Vigil
{
    internal static class Cli
    {
        static void Print(object value)
        {
            Console.WriteLine(new JavaScriptSerializer {MaxJsonLength=16777216}.Serialize(value));
        }
        static int Help(string[] args)
        {
            Console.Error.WriteLine("Vigil 0.3.0 | scan <file-or-folder> [more paths ...] | sandbox <file> | db | update [signed.vdb] | watch <folder> | status");
            return args.Length==1 && args[0]=="--help" ? 0 : 64;
        }
        public static int Main(string[] args)
        {
            Console.OutputEncoding=new UTF8Encoding(false);
            using(var cts=new CancellationTokenSource()) {
                Console.CancelKeyPress+=delegate(object sender,ConsoleCancelEventArgs e){e.Cancel=true;cts.Cancel();};
                try {
                    if(args.Length==0)return Help(args);
                    Report r;
                    switch(args[0]){
                        case "db":
                        case "update":
                            if(args.Length>(args[0]=="db"?1:2))return Help(args);
                            bool updated=args[0]=="update" && (args.Length==1?Catalog.Update():
                                Catalog.Install(Storage.ReadBounded(Storage.Canonical(Path.GetFullPath(args[1])),48*1024*1024)));
                            r=new Report();
                            using(var engine=new Detection(r,cts.Token)){
                                Print(new{revision=r.revision,sha256=Catalog.Current().checksum,updated=updated,hashes=r.hashes,eset=r.eset,ember=r.ember,
                                    drivers=r.known,vulnerable=r.vulnerable,local=r.custom,rules=r.rules,trees=r.trees});
                            }
                            return 0;
                        case "watch":
                            if(args.Length!=2)return Help(args);
                            var guard=new Guard(new GuardConfig{folder=Path.GetFullPath(args[1])},null);
                            guard.Run(cts.Token,s=>Print(new{status=s}),e=>Print(new{notice=e}));
                            return cts.IsCancellationRequested?130:0;
                        case "status":
                            if(args.Length!=1)return Help(args);
                            Print(new{agent=GuardClient.Running(),service=GuardClient.ServiceStatus(),state=Storage.Read<GuardState>(GuardClient.State)});
                            return 0;
                        case "scan":
                            if(args.Length<2)return Help(args);
                            var items=args.Skip(1).Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                            r=Scanner.Run(items,"cli",cts.Token,delegate{});
                            break;
                        case "sandbox":
                            if(args.Length!=2)return Help(args);
                            r=Isolation.Inspect(Path.GetFullPath(args[1]),cts.Token);
                            break;
                        default:return Help(args);
                    }
                    Print(r);
                    if(r.threats>0)return 2;
                    if(cts.IsCancellationRequested)return 130;
                    if(r.state=="error" || r.skipped>0 || r.scanned==0)return 3;
                    return r.warnings>0?1:r.signals>0?4:0;
                } catch(OperationCanceledException){return 130;}
                  catch(Exception ex){Console.Error.WriteLine(ex.Message);return 3;}
            }
        }
    }
}
