using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace Vigil
{
    internal sealed class DownloadMonitor : IDisposable
    {
        [DllImport("shell32.dll")]
        static extern int SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);
        internal static string Downloads()
        {
            var id=new Guid("374DE290-123F-4565-9164-39C4925E467B");
            IntPtr path;
            Marshal.ThrowExceptionForHR(SHGetKnownFolderPath(ref id,0,IntPtr.Zero,out path));
            try { return Marshal.PtrToStringUni(path); }
            finally { Marshal.FreeCoTaskMem(path); }
        }
        readonly FileSystemWatcher watch;
        readonly CancellationTokenSource stop=new CancellationTokenSource();
        readonly Dictionary<string,DateTime> queue=new Dictionary<string,DateTime>(StringComparer.OrdinalIgnoreCase);
        readonly Action<Report> dispatch;
        readonly Action failed;
        public DownloadMonitor(string folder,Action<Report> result,Action error)
        {
            if (!Scanner.Local(folder) || (File.GetAttributes(folder) & FileAttributes.ReparsePoint)!=0)
                throw new IOException("Выберите локальную папку без перенаправления.");
            dispatch=result; failed=error;
            watch=new FileSystemWatcher(folder) { IncludeSubdirectories=false, NotifyFilter=NotifyFilters.FileName|NotifyFilters.LastWrite|NotifyFilters.Size };
            watch.Created += Enqueue;
            watch.Changed += Enqueue;
            watch.Renamed += (o,e) => { lock(queue) queue.Remove(e.OldFullPath); Enqueue(o,e); };
            watch.Deleted += (o,e) => { lock(queue) queue.Remove(e.FullPath); };
            watch.Error += (o,e) => failed();
            watch.EnableRaisingEvents=true;
            Task.Run((Func<Task>)Work);
        }
        void Enqueue(object sender,FileSystemEventArgs e)
        {
            if (new[]{".crdownload",".part",".tmp",".download"}.Contains(Path.GetExtension(e.Name),StringComparer.OrdinalIgnoreCase)) return;
            lock(queue) {
                if (queue.Count>=1024) { failed(); return; }
                queue[e.FullPath]=DateTime.UtcNow.AddMilliseconds(1200);
            }
        }
        async Task Work()
        {
            try {
                while(!stop.IsCancellationRequested) {
                    await Task.Delay(350,stop.Token);
                    string[] paths;
                    lock(queue) {
                        paths=queue.Where(x=>x.Value<=DateTime.UtcNow).Take(32).Select(x=>x.Key).ToArray();
                        foreach (var f in paths) queue.Remove(f);
                    }
                    var items=paths.Where(x=>!Directory.Exists(x)).ToArray();
                    if (items.Length>0) {
                        var r=Scanner.Run(items,"watch",stop.Token,delegate{});
                        if (!stop.IsCancellationRequested) dispatch(r);
                    }
                }
            } catch(OperationCanceledException) { }
              catch(Exception) { if(!stop.IsCancellationRequested) failed(); }
        }
        public void Dispose() { stop.Cancel(); watch.Dispose(); }
    }
}
