using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace Vigil
{
    public sealed class Finding
    {
        public string path, level, reason, source, digest;
    }
    public sealed class Report
    {
        public string kind, target, time, note, state = "ok", hash, isolation;
        public int scanned, skipped, warnings, signals, threats, empty, rules, hashes, members;
        public int hashOnly, known, vulnerable, custom, ember, eset, trees, peCount;
        public long revision;
        public double? score,threshold;
        public Publisher publisher;
        public long bytes, elapsed;
        public List<Finding> details = new List<Finding>();
        public void Add(string path, string level, string reason, string source = null, string digest = null)
        {
            if (level == "threat") threats++;
            else if (level == "warning") warnings++;
            else if (level == "signal") signals++;
            else skipped++;
            // Preserve higher-priority findings even after the bounded log is full.
            if (details.Count >= 100) {
                int i = details.FindIndex(x => x.level == "skip");
                if (i < 0 && (level == "threat" || level == "warning")) i = details.FindIndex(x => x.level == "signal");
                if (i < 0 && level == "threat") i = details.FindIndex(x => x.level == "warning");
                if (i < 0 || level == "skip") return;
                details.RemoveAt(i);
            }
            details.Add(new Finding { path = path, level = level, reason = reason, source = source, digest = digest });
        }
        public void Finish(Stopwatch sw)
        {
            elapsed = sw.ElapsedMilliseconds;
            time = DateTime.Now.ToString("o");
            if (threats > 0 && state == "ok") state = "threat";
            else if (state == "ok" && warnings > 0) state = "warning";
            else if (state == "ok" && skipped > 0) state = "partial";
            else if (state == "ok" && signals > 0) state = "signal";
        }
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
                return "У файла двойное расширение. Последнее расширение " + Path.GetExtension(name) + " допускает запуск кода.";
            return null;
        }
        internal static void ReadError(string path,int code,Report report)
        {
            // Access errors describe coverage, never a verdict from the local engine.
            report.Add(path,"skip",code==225 || code==226
                ? "Система заблокировала чтение. Vigil не проверил содержимое (код " + code + ")."
                : "Ошибка чтения или файл занят (код " + code + ")", "io");
        }
        static void ScanFile(string path, Detection engine, Report r, ref byte[] block, bool single, CancellationToken token)
        {
            var risk = NameRisk(path);
            if (risk != null) r.Add(path,"warning",risk,"filename");
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan)) {
                Vault.VerifyPath(fs.SafeFileHandle,path);
                if (fs.Length > Limit) { engine.HashStream(fs, path, single); Trust.Record(path,fs,r,single); return; }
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
                        r.Add(path,"warning","Структура программы Windows внутри файла с другим расширением","format");
                }
                token.ThrowIfCancellationRequested();
                engine.Scan(block,size,path,single);
                Trust.Record(path,fs,r,single);
            }
        }
        internal static Report Watch(string path,string kind,Detection engine,ref byte[] buffer,CancellationToken cancel)
        {
            var sw=Stopwatch.StartNew();
            var r=new Report{kind=kind,target=path};
            engine.Bind(r);
            try {
                Storage.CheckAncestors(Storage.Canonical(path));
                if((File.GetAttributes(path)&(FileAttributes.ReparsePoint|FileAttributes.Offline|FileAttributes.Directory))!=0)
                    r.Add(path,"skip","Недоступный локальный файл.");
                else ScanFile(path,engine,r,ref buffer,true,cancel);
                if(r.empty>0)r.state="partial";
            } catch(OperationCanceledException){throw;}
              catch(IOException ex){ReadError(path,ex.HResult&65535,r);}
              catch(Exception ex){r.Add(path,"skip",ex.Message);}
            r.Finish(sw);
            return r;
        }
        public static Report Run(string[] paths, string kind, CancellationToken token, Action<int,int,string> progress)
        {
            var sw = Stopwatch.StartNew();
            var r = new Report { kind=kind, target = paths.Length == 1 ? paths[0] : "Выбрано объектов: " + paths.Length };
            long next = 0;
            byte[] block = new byte[65536];
            try {
                using (var engine = new Detection(r,token)) {
                    var roots = new HashSet<string>(paths,StringComparer.OrdinalIgnoreCase);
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
                            if(roots.Contains(path)) Storage.CheckAncestors(path);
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
                            ReadError(path,ex.HResult & 65535,r);
                        }
                        catch (InvalidOperationException ex) { r.Add(path,"skip",ex.Message); }
                        catch (ArgumentException) { r.Add(path,"skip","Недопустимый путь"); }
                        catch (NotSupportedException) { r.Add(path,"skip","Формат пути не поддерживается"); }
                    }
                }
                if (r.scanned == 0 && r.hashOnly == 0 && r.threats == 0) { r.state = "partial"; r.note = "Нет проверенных файлов с содержимым."; }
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
