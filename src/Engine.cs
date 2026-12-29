using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace Vigil
{
    internal sealed class Status
    {
        public bool? enabled, live, behavior, downloads, network, tamper, stale;
        public string version, engine, updated, quick, full, mode;
        public int? active;
        public string[] threats = new string[0];

        static string Stamp(ManagementBaseObject mo, string key)
        {
            var value = mo[key] as string;
            if (string.IsNullOrEmpty(value)) return null;
            try {
                var t = ManagementDateTimeConverter.ToDateTime(value);
                if (t.Year > 2000 && t.Year <= DateTime.Now.Year) return t.ToString("o");
            } catch (ArgumentException) {}
            return null;
        }
        const string Scope = @"\\.\root\Microsoft\Windows\Defender";
        public static Status Read()
        {
            var s = new Status();
            try {
                using (var query = new ManagementObjectSearcher(Scope, "SELECT * FROM MSFT_MpComputerStatus"))
                using (var rows = query.Get()) foreach (ManagementObject row in rows) using(row) {
                    s.enabled = (row["AntivirusEnabled"] as bool?) & (row["AMServiceEnabled"] as bool?);
                    s.live = row["RealTimeProtectionEnabled"] as bool?;
                    s.behavior = row["BehaviorMonitorEnabled"] as bool?;
                    s.downloads = row["IoavProtectionEnabled"] as bool?;
                    s.network = row["NISEnabled"] as bool?;
                    s.version = row["AntivirusSignatureVersion"] as string;
                    s.engine = row["AMEngineVersion"] as string;
                    s.updated = Stamp(row, "AntivirusSignatureLastUpdated");
                    s.quick = Stamp(row, "QuickScanEndTime");
                    s.full = Stamp(row, "FullScanEndTime");
                    s.stale = row["DefenderSignaturesOutOfDate"] as bool?;
                    s.tamper = row["IsTamperProtected"] as bool?;
                    s.mode = row["AMRunningMode"] as string;
                }
            } catch (Exception ex) { Trace.WriteLine(ex.Message); }
            try {
                var found = new List<string>();
                using (var query = new ManagementObjectSearcher(Scope, "SELECT * FROM MSFT_MpThreat"))
                using (var rows = query.Get()) foreach (ManagementObject row in rows) using(row)
                    if ((row["IsActive"] as bool?) == true) found.Add(row["ThreatName"] as string ?? "Defender");
                s.active = found.Count;
                s.threats = found.Take(50).ToArray();
            } catch (Exception ex) { Trace.WriteLine(ex.Message); }
            return s;
        }
    }

    internal static class Defender
    {
        // Only fixed system paths and fixed commands are allowed. Never invoke a shell.
        public static string Tool()
        {
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                                    @"Microsoft\Windows Defender\Platform\CurrentVersion\MpCmdRun.exe");
            if (File.Exists(root)) return root;
            var fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                                        @"Windows Defender\MpCmdRun.exe");
            if (File.Exists(fallback)) return fallback;
            throw new FileNotFoundException("Утилита Microsoft Defender недоступна.");
        }
        public static int Run(string kind, string target = null)
        {
            string cmd;
            switch(kind) {
                case "quick": cmd = "-Scan -ScanType 1"; break;
                case "full": cmd = "-Scan -ScanType 2"; break;
                case "update": cmd = "-SignatureUpdate"; break;
                case "cancel": cmd = "-Scan -Cancel"; break;
                case "deep":
                    if (!Scanner.Local(target) || target.Contains("\"") || (!File.Exists(target) && !Directory.Exists(target)))
                        throw new IOException("Объект больше недоступен.");
                    if ((File.GetAttributes(target) & FileAttributes.ReparsePoint) != 0)
                        throw new IOException("Выберите исходную папку или файл, без ссылки.");
                    cmd = "-Scan -ScanType 3 -File \"" + target.TrimEnd('\\') + (target.Length == 3 ? @"\\" : "") + "\"";
                    break;
                default: throw new ArgumentException("Неизвестный тип проверки.");
            }
            var exe = Tool();
            using (var p = new Process()) {
                p.StartInfo = new ProcessStartInfo(exe, cmd) {
                    WorkingDirectory = Path.GetDirectoryName(exe),
                    UseShellExecute = false, CreateNoWindow = true
                };
                p.Start();
                p.WaitForExit();
                return p.ExitCode;
            }
        }
        public static string Error(int code)
        {
            switch ((uint)code) {
                case 2: return "Проверьте журнал защиты Windows. Возможна необработанная угроза или ошибка проверки.";
                case 5: case 0x80070005: return "Недостаточно прав. Выполните действие в «Безопасности Windows».";
                case 0x8050800C: return "Защитник уже выполняет проверку. Повторите позже.";
                case 0x800106BA: return "Служба Microsoft Defender недоступна.";
                default: return "Defender вернул код 0x" + code.ToString("X8") + ". Откройте «Безопасность Windows» для диагностики.";
            }
        }
    }

    public sealed class Finding
    {
        public string path, level, reason;
    }
    public sealed class Report
    {
        public string kind, target, time, note, state = "ok", hash;
        public int scanned, skipped, warnings, threats, empty, rules, hashes, members;
        public bool amsi;
        public long bytes, elapsed;
        public List<Finding> details = new List<Finding>();
        public void Add(string path, string level, string reason)
        {
            if (level == "threat") threats++;
            else if (level == "warning") warnings++;
            else skipped++;
            // Preserve higher-priority findings even after the bounded log is full.
            if (details.Count >= 100) {
                int i = details.FindIndex(x => x.level == "skip");
                if (i < 0 && level == "threat") i = details.FindIndex(x => x.level == "warning");
                if (i < 0 || level == "skip") return;
                details.RemoveAt(i);
            }
            details.Add(new Finding { path = path, level = level, reason = reason });
        }
        public void Finish(Stopwatch sw)
        {
            elapsed = sw.ElapsedMilliseconds;
            time = DateTime.Now.ToString("o");
            if (threats > 0) state = "threat";
            else if (state == "ok" && (warnings > 0 || skipped > 0)) state = "warning";
        }
    }

    internal sealed class Amsi : IDisposable
    {
        [DllImport("amsi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int AmsiInitialize(string name, out IntPtr ctx);
        [DllImport("amsi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int AmsiScanBuffer(IntPtr ctx, [In] byte[] bytes, uint size, string name, IntPtr session, out int result);
        [DllImport("amsi.dll", ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern void AmsiUninitialize(IntPtr ctx);
        IntPtr ctx;
        public Amsi()
        {
            if (AmsiInitialize("Vigil/1.0", out ctx) != 0 || ctx == IntPtr.Zero)
                throw new InvalidOperationException("AMSI недоступен. Проверьте антивирус Windows.");
        }
        public int Scan(byte[] bytes, int size, string path)
        {
            int verdict;
            int hr = AmsiScanBuffer(ctx, bytes, (uint)size, path, IntPtr.Zero, out verdict);
            if (hr != 0) throw new InvalidOperationException("Ошибка AMSI 0x" + hr.ToString("X8"));
            return verdict;
        }
        public void Dispose() { if (ctx != IntPtr.Zero) AmsiUninitialize(ctx); ctx = IntPtr.Zero; }
    }

    internal static class Scanner
    {
        public const int Limit = 64 * 1024 * 1024;
        static readonly HashSet<string> Programs = new HashSet<string>(
            ".exe .scr .com .msi .hta .bat .cmd .vbs .vbe .lnk .pif .js .jse .ps1 .wsf .cpl .reg".Split(' '), StringComparer.OrdinalIgnoreCase);
        static readonly HashSet<string> Docs = new HashSet<string>(
            ".jpg .jpeg .gif .png .mp3 .mp4 .txt .pdf .doc .docx .xls .xlsx .ppt .pptx .rtf .zip .rar .7z .csv .webp".Split(' '), StringComparer.OrdinalIgnoreCase);
        public static bool Local(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 3 || path[1] != ':' || path[2] != '\\' ||
                !char.IsLetter(path[0]) || path.IndexOf(':',2) >= 0) return false;
            var type = new DriveInfo(path.Substring(0,3)).DriveType;
            return type == DriveType.Fixed || type == DriveType.Removable || type == DriveType.CDRom;
        }
        internal static string NameRisk(string path)
        {
            var name = Path.GetFileName(path);
            if (name.IndexOfAny(new []{'\u202e','\u202d','\u202b','\u2067'}) >= 0) return "Символы изменения направления текста в имени";
            if (Programs.Contains(Path.GetExtension(name)) && Docs.Contains(Path.GetExtension(Path.GetFileNameWithoutExtension(name).TrimEnd())))
                return "Двойное расширение скрывает исполняемый формат";
            return null;
        }
        internal static void Interpret(int verdict, string path, Report r)
        {
            if (verdict >= 32768) r.Add(path, "threat", "AMSI обнаружил вредоносное содержимое");
            else if (verdict >= 16384 && verdict <= 20479) r.Add(path, "warning", "Объект заблокирован политикой администратора");
        }
        static void ScanFile(string path, Detection engine, Report r, ref byte[] block, bool single, CancellationToken token)
        {
            var risk = NameRisk(path);
            if (risk != null) r.Add(path,"warning",risk);
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan)) {
                if (fs.Length > Limit) { r.Add(path,"skip","Больше 64 МиБ. Используйте проверку Defender."); return; }
                int size = (int)fs.Length;
                if (size == 0) { r.empty++; return; }
                if (block.Length < size) block = new byte[Math.Min(Limit, Math.Max(size, block.Length*2))];
                int offset = 0;
                while (offset < size) {
                    token.ThrowIfCancellationRequested();
                    int n = fs.Read(block, offset, Math.Min(size-offset, 262144));
                    if (n == 0) throw new EndOfStreamException();
                    offset += n;
                }
                if (risk == null && size > 64 && block[0]==77 && block[1]==90 && Docs.Contains(Path.GetExtension(path))) {
                    int pe = BitConverter.ToInt32(block,60);
                    if (pe >= 64 && pe <= size-4 && BitConverter.ToInt32(block,pe)==0x4550)
                        r.Add(path,"warning","Структура программы Windows внутри файла с другим расширением");
                }
                token.ThrowIfCancellationRequested();
                engine.Scan(block,size,path,single);
            }
        }
        public static Report Run(string[] paths, string kind, CancellationToken token, Action<int,int,string> progress)
        {
            var sw = Stopwatch.StartNew();
            var r = new Report { kind=kind, target = paths.Length == 1 ? paths[0] : "Выбрано объектов: " + paths.Length };
            long next = 0;
            byte[] block = new byte[65536];
            try {
                using (var engine = new Detection(r,token)) {
                    var pending = new Stack<string>(paths.Reverse());
                    while (pending.Count > 0) {
                        token.ThrowIfCancellationRequested();
                        string path = pending.Pop();
                        if (sw.ElapsedMilliseconds >= next) {
                            progress(r.scanned, r.skipped, path);
                            next = sw.ElapsedMilliseconds + 120;
                        }
                        try {
                            if (!Local(path)) { r.Add(path,"skip","Поддерживаются только локальные диски"); continue; }
                            var attrs = File.GetAttributes(path);
                            if ((attrs & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0) {
                                r.Add(path,"skip","Ссылка или облачный объект"); continue;
                            }
                            if ((attrs & FileAttributes.Directory) != 0) {
                                foreach (var item in Directory.EnumerateFileSystemEntries(path)) {
                                    token.ThrowIfCancellationRequested();
                                    pending.Push(item);
                                }
                            } else ScanFile(path,engine,r,ref block,paths.Length==1 && paths[0]==path,token);
                        } catch (OperationCanceledException) { throw; }
                        catch (UnauthorizedAccessException) { r.Add(path,"skip","Нет доступа"); }
                        catch (IOException ex) {
                            if ((ex.HResult & 65535) == 225 || (ex.HResult & 65535) == 226)
                                r.Add(path,"threat","Антивирус Windows заблокировал чтение объекта");
                            else r.Add(path,"skip","Ошибка чтения или файл занят (код " + (ex.HResult & 65535) + ")");
                        }
                        catch (InvalidOperationException ex) { r.Add(path,"skip",ex.Message); }
                        catch (ArgumentException) { r.Add(path,"skip","Недопустимый путь"); }
                        catch (NotSupportedException) { r.Add(path,"skip","Формат пути не поддерживается"); }
                    }
                }
                if (r.scanned == 0 && r.threats == 0) { r.state = "warning"; r.note = "Нет проверенных файлов с содержимым."; }
            } catch (OperationCanceledException) { r.state = "cancel"; r.note = "Проверка прервана. Часть объектов могла остаться без проверки."; }
              catch (Exception e) { r.state = "error"; r.note = "Проверка не завершена. " + e.Message; }
            finally { Array.Clear(block,0,block.Length); }
            r.Finish(sw);
            return r;
        }
    }

    internal static class Journal
    {
        public static List<Report> Load(string file)
        {
            if (!File.Exists(file)) return new List<Report>();
            byte[] data = ProtectedData.Unprotect(File.ReadAllBytes(file),null,DataProtectionScope.CurrentUser);
            return new JavaScriptSerializer {MaxJsonLength=16777216}.Deserialize<List<Report>>(Encoding.UTF8.GetString(data));
        }
        public static void Save(string file, List<Report> reports)
        {
            byte[] data = Encoding.UTF8.GetBytes(new JavaScriptSerializer {MaxJsonLength=16777216}.Serialize(reports));
            string temp = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllBytes(temp,ProtectedData.Protect(data,null,DataProtectionScope.CurrentUser));
            if (File.Exists(file)) File.Replace(temp,file,null); else File.Move(temp,file);
        }
    }
}
