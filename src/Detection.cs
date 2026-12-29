using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Vigil
{
    // One instance per scanning thread. Delegates stay rooted until the native scanner is destroyed.
    internal sealed class Yara : IDisposable
    {
        const string Dll = "yara_x_capi.dll";
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate void Match(IntPtr rule, IntPtr context);
        [DllImport(Dll)] static extern int yrx_compiler_create(uint flags, out IntPtr compiler);
        [DllImport(Dll)] static extern int yrx_compiler_add_source(IntPtr compiler, byte[] src);
        [DllImport(Dll)] static extern IntPtr yrx_compiler_build(IntPtr compiler);
        [DllImport(Dll)] static extern void yrx_compiler_destroy(IntPtr compiler);
        [DllImport(Dll)] static extern int yrx_scanner_create(IntPtr rules, out IntPtr scanner);
        [DllImport(Dll)] static extern int yrx_scanner_on_matching_rule(IntPtr scanner, Match callback, IntPtr user);
        [DllImport(Dll)] static extern int yrx_scanner_set_timeout(IntPtr scanner, ulong seconds);
        [DllImport(Dll)] static extern int yrx_scanner_scan(IntPtr scanner, [In] byte[] bytes, UIntPtr size);
        [DllImport(Dll)] static extern int yrx_rule_identifier(IntPtr rule, out IntPtr id, out UIntPtr size);
        [DllImport(Dll)] static extern int yrx_rules_count(IntPtr rules);
        [DllImport(Dll)] static extern IntPtr yrx_last_error();
        [DllImport(Dll)] static extern void yrx_rules_destroy(IntPtr rules);
        [DllImport(Dll)] static extern void yrx_scanner_destroy(IntPtr scanner);
        IntPtr rules, scanner;
        readonly Match onMatch;
        readonly List<string> hits = new List<string>();
        public int Count { get { return yrx_rules_count(rules); } }
        static void Check(int error)
        {
            if (error != 0) throw new InvalidOperationException("YARA-X: " + Marshal.PtrToStringAnsi(yrx_last_error()));
        }
        public Yara(string root)
        {
            onMatch = OnMatch;
            IntPtr compiler;
            Check(yrx_compiler_create(32, out compiler)); // disable include directives
            try {
                foreach (string file in Directory.GetFiles(root,"*.yar").OrderBy(x=>x)) {
                    string text = File.ReadAllText(file,Encoding.UTF8);
                    if (text.Contains('\0')) throw new InvalidDataException("NUL in rule file");
                    Check(yrx_compiler_add_source(compiler, Encoding.UTF8.GetBytes(text + "\0")));
                }
                rules = yrx_compiler_build(compiler);
                if (rules==IntPtr.Zero || Count==0) throw new InvalidDataException("Нет правил YARA-X.");
                Check(yrx_scanner_create(rules,out scanner));
                Check(yrx_scanner_set_timeout(scanner,5));
                Check(yrx_scanner_on_matching_rule(scanner,onMatch,IntPtr.Zero));
            } catch { Dispose(); throw; }
            finally { yrx_compiler_destroy(compiler); }
        }
        void OnMatch(IntPtr rule, IntPtr context)
        {
            IntPtr id;
            UIntPtr len;
            if (yrx_rule_identifier(rule,out id,out len)==0 && hits.Count < 50)
                hits.Add(Marshal.PtrToStringAnsi(id,(int)len.ToUInt64()));
        }
        public List<string> Scan(byte[] data,int size)
        {
            hits.Clear();
            Check(yrx_scanner_scan(scanner,data,(UIntPtr)(uint)size));
            return hits;
        }
        public void Dispose()
        {
            if (scanner!=IntPtr.Zero) yrx_scanner_destroy(scanner);
            if (rules!=IntPtr.Zero) yrx_rules_destroy(rules);
            scanner=rules=IntPtr.Zero;
            GC.KeepAlive(onMatch);
        }
    }

    internal sealed class Detection : IDisposable
    {
        public static string DirectoryPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"rules");
        readonly HashSet<string> malicious = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> vulnerable = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Yara yara;
        readonly HashSet<string> custom = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly SHA256 sha = SHA256.Create();
        readonly Report report;
        readonly CancellationToken token;
        public Detection(Report r,CancellationToken cancel)
        {
            report=r; token=cancel;
            foreach (var name in new[]{"samples_malicious.sha256","samples_vulnerable.sha256","local.sha256"}) {
                var file=Path.Combine(DirectoryPath,name);
                if (name=="local.sha256" && !File.Exists(file)) continue;
                var db=name=="samples_vulnerable.sha256" ? vulnerable : name=="local.sha256" ? custom : malicious;
                foreach(string raw in File.ReadLines(file)) {
                    string line=raw.Trim();
                    if (line.Length==0 || line.StartsWith("#")) continue;
                    if (line.Length!=64 || !line.All(Uri.IsHexDigit)) throw new InvalidDataException("Ошибочная строка в " + name);
                    db.Add(line);
                }
                if (db!=custom && db.Count == 0) throw new InvalidDataException("База хешей пуста: " + name);
            }
            yara=new Yara(DirectoryPath);
            r.rules=yara.Count; r.known=malicious.Count; r.vulnerable=vulnerable.Count; r.custom=custom.Count;
            r.hashes=r.known+r.vulnerable+r.custom;
        }
        public void Dispose() { yara.Dispose(); sha.Dispose(); }

        void MatchDigest(byte[] hash,string path,bool single)
        {
            string digest=BitConverter.ToString(hash).Replace("-","").ToLowerInvariant();
            if(single) report.hash=digest;
            if(malicious.Contains(digest))
                report.Add(path,"threat","Точное совпадение с хешем вредоносного драйвера из LOLDrivers.","LOLDrivers/malicious",digest);
            if(custom.Contains(digest))
                report.Add(path,"threat","Совпадение с вашим списком local.sha256. Проверьте происхождение записи.","local.sha256",digest);
            if(vulnerable.Contains(digest))
                report.Add(path,"warning","Уязвимый драйвер по данным LOLDrivers. Проверьте обновления производителя.","LOLDrivers/vulnerable",digest);
        }

        public void HashStream(Stream input,string path,bool single)
        {
            // Hash all bytes even when content inspection would exceed our in-memory limit.
            var buffer=new byte[262144];
            try {
                sha.Initialize();
                long total=0;
                for(;;) {
                    token.ThrowIfCancellationRequested();
                    int n=input.Read(buffer,0,buffer.Length);
                    if(n==0) break;
                    sha.TransformBlock(buffer,0,n,null,0);
                    total+=n;
                }
                if(total!=input.Length) throw new EndOfStreamException();
                sha.TransformFinalBlock(buffer,0,0);
                MatchDigest(sha.Hash,path,single);
                report.hashOnly++;
                report.bytes+=total;
                report.Add(path,"skip","Больше 64 МиБ. Сверен только SHA-256, анализ содержимого и вложений пропущен.","size");
            } finally { sha.Initialize(); Array.Clear(buffer,0,buffer.Length); }
        }

        // Limits are shared by all descendants of one top-level archive.
        sealed class Budget { public int entries=512; public long bytes=128L*1024*1024; }
        public void Scan(byte[] data, int length, string path, bool single)
        {
            Inspect(data,length,path,single,0,new Budget());
        }
        static readonly uint[] crcTable = CreateCrcTable();
        static uint[] CreateCrcTable()
        {
            var table=new uint[256];
            for(uint i=0;i<256;i++) {
                uint c=i;
                for(int bit=0;bit<8;bit++) c=(c & 1)==0 ? c >> 1 : (c >> 1)^0xedb88320u;
                table[i]=c;
            }
            return table;
        }
        static uint Crc(byte[] bytes)
        {
            uint crc=0xffffffff;
            foreach(byte b in bytes) crc=(crc>>8)^crcTable[(crc^b)&255];
            return ~crc;
        }

        // Restrict parsing to single-disk ZIP, never follow local paths supplied by the archive.
        static uint[] ReadCatalog(byte[] data,int size,int remaining)
        {
            int end=size-22;
            while(end>=0 && end>=size-65557 && BitConverter.ToUInt32(data,end)!=0x06054b50) end--;
            if(end<0 || end<size-65557 || end+22+BitConverter.ToUInt16(data,end+20)!=size ||
                BitConverter.ToUInt32(data,end+4)!=0) throw new InvalidDataException();
            int count=BitConverter.ToUInt16(data,end+10);
            long start=BitConverter.ToUInt32(data,end+16), length=BitConverter.ToUInt32(data,end+12);
            if(count>remaining || length>4*1024*1024 || start+length!=end ||
                BitConverter.ToUInt16(data,end+8)!=count) throw new InvalidDataException();
            var checksums=new uint[count];
            int pos=(int)start;
            for(int i=0;i<count;i++) {
                if(pos+46>end || BitConverter.ToUInt32(data,pos)!=0x02014b50 ||
                    (BitConverter.ToUInt16(data,pos+8)&1)!=0) throw new InvalidDataException();
                checksums[i]=BitConverter.ToUInt32(data,pos+16);
                pos+=46+BitConverter.ToUInt16(data,pos+28)+BitConverter.ToUInt16(data,pos+30)+BitConverter.ToUInt16(data,pos+32);
            }
            if(pos!=end) throw new InvalidDataException();
            return checksums;
        }
        static string Explain(string rule)
        {
            string reason;
            switch(rule) {
                case "Vigil_Ransom_Demand": reason="Текст похож на требование выкупа за расшифровку файлов."; break;
                case "Vigil_Office_AutoStart_Network": reason="Встречаются признаки автозапуска макроса и обращения к системным объектам."; break;
                case "Vigil_Script_Staged_Content": reason="В сценарии есть признаки сетевого запроса, сохранения данных и вызова оболочки."; break;
                case "Vigil_PE_Wallet_And_Browser_Data": reason="В программе встречаются имена хранилищ браузера и криптокошельков."; break;
                case "Vigil_PDF_Interactive_Embedded": reason="В PDF есть признаки сценария, действия при открытии и запуска либо вложения."; break;
                case "Vigil_Archive_External_Template": reason="Документ содержит ссылку на внешний шаблон."; break;
                case "Vigil_HTA_Network_Shell": reason="В HTA обнаружены признаки сетевого обращения и использования оболочки."; break;
                default: reason="Совпадение с дополнительным правилом."; break;
            }
            return reason+" (YARA-X · "+rule+")";
        }
        void Inspect(byte[] data, int size, string path, bool single, int depth, Budget budget)
        {
            token.ThrowIfCancellationRequested();
            MatchDigest(sha.ComputeHash(data,0,size),path,single);
            try {
                foreach (string rule in yara.Scan(data,size)) report.Add(path,"warning",Explain(rule),"YARA-X");
            } catch (InvalidOperationException ex) { report.Add(path,"skip",ex.Message,"YARA-X"); }
            report.scanned++; report.bytes+=size;
            if (depth>0) report.members++;
            if (size<4 || data[0]!=80 || data[1]!=75 || !((data[2]==3 && data[3]==4) || (data[2]==5 && data[3]==6))) return;
            if (depth>=3) { report.Add(path,"skip","Достигнут предел вложенности ZIP"); return; }
            try {
                // Check the central directory count before ZipArchive allocates its entry table.
                uint[] checksums=ReadCatalog(data,size,budget.entries);
                int index=0;
                using (var stream=new MemoryStream(data,0,size,false))
                using (var zip=new ZipArchive(stream,ZipArchiveMode.Read,false)) {
                    if(zip.Entries.Count!=checksums.Length) throw new InvalidDataException();
                    foreach (var entry in zip.Entries) {
                        uint expected=checksums[index++];
                        token.ThrowIfCancellationRequested();
                        if (--budget.entries<0) { report.Add(path,"skip","Лимит вложений ZIP"); break; }
                        if (entry.Length==0 && entry.FullName.EndsWith("/")) continue;
                        string name=entry.FullName;
                        string inner=path+" › "+(name.Length>240 ? name.Substring(0,240)+"…" : name);
                        if (name.StartsWith("/") || name.Contains(":") || name.Replace('\\','/').Split('/').Contains("..") || name.StartsWith("\\"))
                            report.Add(inner,"warning","Небезопасный путь внутри архива");
                        string risk=Scanner.NameRisk(name.Replace('/','\\'));
                        if (risk!=null) report.Add(inner,"warning",risk);
                        if (entry.Length>16*1024*1024 || entry.Length>budget.bytes || entry.Length>200L*Math.Max(1L,entry.CompressedLength)) {
                            report.Add(inner,"skip","Превышен лимит размера или сжатия ZIP"); continue;
                        }
                        budget.bytes-=entry.Length;
                        try {
                            using (var input=entry.Open()) {
                                var bytes=new byte[(int)entry.Length];
                                int pos=0;
                                while (pos<bytes.Length) {
                                    token.ThrowIfCancellationRequested();
                                    int got=input.Read(bytes,pos,Math.Min(65536,bytes.Length-pos));
                                    if (got==0) throw new InvalidDataException();
                                    pos+=got;
                                }
                                if (input.ReadByte()!=-1 || Crc(bytes)!=expected) throw new InvalidDataException();
                                if (pos>0) Inspect(bytes,pos,inner,false,depth+1,budget);
                                else report.empty++;
                            }
                        } catch (InvalidDataException) { report.Add(inner,"skip","Повреждённое, зашифрованное или неподдерживаемое вложение"); }
                    }
                }
            } catch (InvalidDataException) { report.Add(path,"skip","ZIP повреждён, зашифрован или превышен лимит каталога"); }
              catch (ArgumentException) { report.Add(path,"skip","Недопустимое имя в ZIP"); }
              catch (NotSupportedException) { report.Add(path,"skip","Формат ZIP не поддерживается"); }
        }
    }
}
