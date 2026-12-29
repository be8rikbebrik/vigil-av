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
        public static int Main(string[] args)
        {
            Console.OutputEncoding = new UTF8Encoding(false);
            if (args.Length < 2 || args[0] != "scan") {
                Console.Error.WriteLine("Vigil CLI | vigil-cli scan <file-or-folder> [more paths ...]");
                return args.Length==1 && args[0]=="--help" ? 0 : 64;
            }
            using (var cts = new CancellationTokenSource()) {
                Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e) { e.Cancel = true; cts.Cancel(); };
                try {
                    var items=args.Skip(1).Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                    var report = Scanner.Run(items,"cli",cts.Token,delegate{});
                    Console.WriteLine(new JavaScriptSerializer {MaxJsonLength=16777216}.Serialize(report));
                    if (report.threats>0) return 2;
                    if (cts.IsCancellationRequested) return 130;
                    if (report.state=="error" || report.skipped>0 || !report.amsi || report.scanned==0) return 3;
                    return report.warnings>0 ? 1 : 0;
                } catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 3; }
            }
        }
    }
}
