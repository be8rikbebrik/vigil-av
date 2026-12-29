using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Vigil
{
    public sealed class StoredFile
    {
        public string id, kind, path, digest, saved, modified, reason;
        public int size;
        public byte[] zone;
    }

    public sealed class RecoveryResult
    {
        public int restored,failed,total;
        public bool cancelled;
        public string folder,firstError;
    }

    // One encrypted file per item. File name, original path and zone are protected too.
    // Header and payload are bound to an opaque ID, contents are rechecked before a move.
    internal static class Vault
    {
        const int HeaderLimit=131072, Overhead=65536;
        public const int DocumentLimit=8*1024*1024;
        public const long DocumentQuota=512L*1024*1024;
        public const int DocumentCount=2048;
        public const string Quarantine="quarantine", Recovery="recovery";
        static readonly HashSet<string> Documents=new HashSet<string>(
            ".doc .docx .docm .ppt .pptx .xls .xlsm .xlsx .odt .odp .ods .pdf .rtf .txt .md .csv .jpg .jpeg .png .webp .heic .psd .dwg .tif .tiff .svg".Split(' '),
            StringComparer.OrdinalIgnoreCase);
        public static bool Document(string path) { return Documents.Contains(Path.GetExtension(path)); }
        public static string Folder(string kind)
        {
            if(kind!=Quarantine && kind!=Recovery) throw new InvalidDataException("Неизвестный раздел.");
            return Storage.FileAt(kind);
        }
        static string Location(string kind,string id)
        {
            Guid value;
            if(!Guid.TryParseExact(id,"N",out value)) throw new InvalidDataException("Некорректный номер копии.");
            return Path.Combine(Folder(kind),value.ToString("N")+".vlt");
        }
        internal static void UserPath(string path)
        {
            Storage.Canonical(path);
            Storage.CheckAncestors(path);
            foreach(string reserved in new[]{Storage.Home,AppDomain.CurrentDomain.BaseDirectory,
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)}) {
                if(!string.IsNullOrEmpty(reserved) && Storage.Within(reserved,path))
                    throw new IOException("Системная папка, автозагрузка или каталог Vigil. Действие запрещено.");
            }
        }
        [StructLayout(LayoutKind.Sequential)]
        struct NativeInfo
        {
            internal uint attrs;
            internal System.Runtime.InteropServices.ComTypes.FILETIME created,accessed,written;
            internal uint volume,high,low,links,idHigh,idLow;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,out NativeInfo record);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int type,[Out] byte[] value,uint size);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle h,int type,ref int value,uint size);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,uint size,uint flags);

        internal static void VerifyPath(SafeFileHandle h,string path)
        {
            var name=new StringBuilder(Math.Max(512,path.Length+12));
            var count=GetFinalPathNameByHandle(h,name,(uint)name.Capacity,0);
            if(count==0 || count>=name.Capacity || !name.ToString().Equals(@"\\?\"+Path.GetFullPath(path),StringComparison.OrdinalIgnoreCase))
                throw new IOException("Путь к файлу был перенаправлен.");
        }
        static byte[] Zone(string path,SafeFileHandle h)
        {
            var streams=new byte[65536];
            if(!GetFileInformationByHandleEx(h,7,streams,(uint)streams.Length))
                throw new IOException("Не удалось проверить потоки файла. Нужен локальный том NTFS.",new Win32Exception());
            int at=0;
            byte[] zone=null;
            while(true) {
                if(at<0 || at>streams.Length-24)throw new InvalidDataException();
                int next=BitConverter.ToInt32(streams,at),len=BitConverter.ToInt32(streams,at+4);
                if(len<0 || (len&1)!=0 || len>streams.Length-at-24)throw new InvalidDataException();
                string name=Encoding.Unicode.GetString(streams,at+24,len);
                if(name.Equals(":Zone.Identifier:$DATA",StringComparison.OrdinalIgnoreCase)) {
                    using(var z=CreateFile(path+":Zone.Identifier",0x80000000,7,IntPtr.Zero,3,0x00200000,IntPtr.Zero)) {
                        if(z.IsInvalid)throw new IOException("Не удалось сохранить метку загрузки.",new Win32Exception());
                        using(var f=new FileStream(z,FileAccess.Read))zone=ReadExactly(f,32768);
                    }
                } else if(name!="::$DATA") throw new IOException("У файла есть дополнительные потоки. Оригинал сохранён на месте.");
                if(next==0)return zone;
                if(next<24 || next>streams.Length-at)throw new InvalidDataException();
                at+=next;
            }
        }
        static byte[] ReadExactly(Stream f,int limit)
        {
            if(f.Length>limit || f.Length<=0)throw new IOException("Файл пуст или превышает допустимый размер.");
            byte[] b=new byte[(int)f.Length];int pos=0;
            while(pos<b.Length) {
                int n=f.Read(b,pos,b.Length-pos);
                if(n==0) throw new EndOfStreamException();
                pos+=n;
            }
            return b;
        }
        static byte[] Entropy(string id,string kind,bool body)
        {
            return Encoding.ASCII.GetBytes("Vigil.3/"+kind+"/"+id+(body?"/data":"/info"));
        }
        static StoredFile Open(string kind,string id,bool full,out byte[] content)
        {
            content=null;
            string file=Location(kind,id);
            Storage.CheckAncestors(file);
            if((File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0) throw new IOException("Ссылка в хранилище.");
            using(var f=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var r=new BinaryReader(f)) {
                if(r.ReadInt32()!=0x33544756)throw new InvalidDataException("Неизвестный формат копии.");
                int len=r.ReadInt32();
                if(len<=0 || len>HeaderLimit || f.Length<=len+8) throw new InvalidDataException();
                var head=ProtectedData.Unprotect(r.ReadBytes(len),Entropy(id,kind,false),DataProtectionScope.CurrentUser);
                var item=new JavaScriptSerializer().Deserialize<StoredFile>(Encoding.UTF8.GetString(head));
                long rest=f.Length-f.Position;
                if(item==null || item.id!=id || item.kind!=kind || !Storage.IsHash(item.digest) || item.size<1 ||
                   item.size>Scanner.Limit || rest<item.size || rest>item.size+Overhead) throw new InvalidDataException("Повреждены данные копии.");
                if(full) {
                    content=ProtectedData.Unprotect(r.ReadBytes((int)rest),Entropy(id,kind,true),DataProtectionScope.CurrentUser);
                    if(content.Length!=item.size || Storage.Digest(content)!=item.digest)throw new InvalidDataException("Контрольная сумма не совпадает.");
                }
                return item;
            }
        }
        public static StoredFile Metadata(string kind,string id)
        {
            byte[] unused;
            var item=Open(kind,id,false,out unused);
            item.zone=null;
            return item;
        }
        public static List<StoredFile> List(string kind,out int unreadable)
        {
            string root=Folder(kind);
            unreadable=0;
            var items=new List<StoredFile>();
            if(!Directory.Exists(root))return items;
            Storage.CheckAncestors(Path.Combine(root,"entry"));
            foreach(var file in Directory.EnumerateFiles(root,"*.vlt")){
                try { items.Add(Metadata(kind,Path.GetFileNameWithoutExtension(file))); }
                catch(Exception) { unreadable++; }
            }
            return items.OrderByDescending(x=>x.saved,StringComparer.Ordinal).ToList();
        }
        static void Persist(StoredFile item,byte[] content)
        {
            string file=Location(item.kind,item.id);
            byte[] header=Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(item));
            byte[] info=ProtectedData.Protect(header,Entropy(item.id,item.kind,false),DataProtectionScope.CurrentUser);
            if(info.Length>HeaderLimit) throw new IOException("Слишком длинное описание.");
            byte[] payload=ProtectedData.Protect(content,Entropy(item.id,item.kind,true),DataProtectionScope.CurrentUser);
            Directory.CreateDirectory(Folder(item.kind));
            Storage.CheckAncestors(file);
            string temp=file+".tmp";
            try {
                using(var f=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                using(var writer=new BinaryWriter(f)){
                    writer.Write(0x33544756);writer.Write(info.Length);writer.Write(info);writer.Write(payload);
                    writer.Flush();f.Flush(true);
                }
                File.Move(temp,file);
                byte[] roundtrip;
                var stored=Open(item.kind,item.id,true,out roundtrip);
                Array.Clear(roundtrip,0,roundtrip.Length);
                if(stored.digest!=item.digest || stored.path!=item.path) throw new InvalidDataException("Копия не прошла проверку.");
            } finally { if(File.Exists(temp))File.Delete(temp); }
        }
        // Only the confirmed single-file quarantine path can request DELETE access.
        // Never reopen the file by name to perform removal.
        public static StoredFile Isolate(string path,string expected,string reason)
        {
            if(!Storage.IsHash(expected)) throw new IOException("Сначала проверьте отдельный файл.");
            return Save(Storage.Canonical(path),expected,reason,true);
        }
        public static StoredFile Snapshot(string path,string expected)
        {
            if(!Document(path) || !Storage.IsHash(expected))throw new IOException("Нет подтверждения содержимого документа.");
            return Save(Storage.Canonical(path),expected,"Исходная копия",false);
        }
        static StoredFile Save(string path,string expected,string reason,bool move)
        {
            UserPath(path);
            using(var h=CreateFile(path,move?0x80010000U:0x80000000U,move?0U:1U,IntPtr.Zero,3,0x00200000,IntPtr.Zero)) {
                if(h.IsInvalid)throw new IOException("Файл занят или защищён от доступа.",new Win32Exception());
                NativeInfo info;
                if(!GetFileInformationByHandle(h,out info) || info.links!=1 ||
                  ((FileAttributes)info.attrs & (FileAttributes.Directory|FileAttributes.ReparsePoint|FileAttributes.Offline|FileAttributes.Encrypted))!=0)
                    throw new IOException("Требуется обычный локальный файл без ссылок и EFS.");
                VerifyPath(h,path);
                var zone=Zone(path,h);
                using(var stream=new FileStream(h,FileAccess.Read)) {
                    var data=ReadExactly(stream,move?Scanner.Limit:DocumentLimit);
                    try {
                        var digest=Storage.Digest(data);
                        if(!digest.Equals(expected,StringComparison.OrdinalIgnoreCase)) throw new IOException("Файл изменился после проверки. Проверьте его заново.");
                        var item=new StoredFile {id=Guid.NewGuid().ToString("N"),kind=move?Quarantine:Recovery,
                            path=path,digest=digest,size=data.Length,reason=reason,zone=zone,saved=DateTime.UtcNow.ToString("o"),
                            modified=DateTime.FromFileTimeUtc(((long)info.written.dwHighDateTime<<32)|(uint)info.written.dwLowDateTime).ToString("o")};
                        Persist(item,data);
                        if(move) {
                            int delete=1;
                            if(!SetFileInformationByHandle(h,4,ref delete,4))
                                throw new IOException("Зашифрованная копия создана, но оригинал остался на месте.",new Win32Exception());
                        }
                        item.zone=null;
                        return item;
                    } finally { Array.Clear(data,0,data.Length); }
                }
            }
        }
        static void WriteZone(string temp,byte[] zone)
        {
            if(zone==null)return;
            using(var h=CreateFile(temp+":Zone.Identifier",0x40000000,0,IntPtr.Zero,1,0x00200000,IntPtr.Zero)){
                if(h.IsInvalid)throw new IOException("Не удалось сохранить метку загрузки. Выберите папку на NTFS.",new Win32Exception());
                using(var f=new FileStream(h,FileAccess.Write)){ f.Write(zone,0,zone.Length);f.Flush(true); }
            }
        }
        // The destination is selected via a native dialog. File.Move never replaces an existing file.
        public static void Restore(string kind,string id,string destination)
        {
            string dest=Storage.Canonical(destination);
            UserPath(dest);
            if(File.Exists(dest)||Directory.Exists(dest)) throw new IOException("Файл уже существует. Выберите другое имя.");
            string temp=Path.Combine(Path.GetDirectoryName(dest),".vigil-"+Guid.NewGuid().ToString("N")+".tmp");
            byte[] data;
            var item=Open(kind,id,true,out data);
            try {
                using(var f=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                    f.Write(data,0,data.Length);f.Flush(true);
                }
                WriteZone(temp,item.zone ?? (kind==Quarantine?Encoding.ASCII.GetBytes("[ZoneTransfer]\r\nZoneId=3\r\n"):null));
                File.SetLastWriteTimeUtc(temp,DateTime.Parse(item.modified,null,System.Globalization.DateTimeStyles.RoundtripKind));
                File.Move(temp,dest);
            } finally {
                Array.Clear(data,0,data.Length);
                if(File.Exists(temp))File.Delete(temp);
            }
        }
        // Restore only the document store. The destination is always a new directory.
        // Never reconstruct parent paths from file metadata. Identical names get different prefixes.
        public static RecoveryResult RestoreDocuments(string folder,System.Threading.CancellationToken stop,Action<int,int> progress)
        {
            string root=Storage.Canonical(folder);
            UserPath(root);
            if(!Directory.Exists(root))throw new IOException("Папка для восстановления недоступна.");
            int damaged;
            var docs=List(Recovery,out damaged);
            if(docs.Count==0)throw new IOException("Нет доступных копий документов.");
            string dir=Path.Combine(root,"Vigil-Recovery-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N").Substring(0,8));
            UserPath(dir);
            if(Directory.Exists(dir))throw new IOException("Выберите новую папку.");
            Directory.CreateDirectory(dir);
            var summary=new RecoveryResult{folder=dir,total=docs.Count+damaged,failed=damaged};
            int index=0;
            foreach(var item in docs) {
                if(stop.IsCancellationRequested){summary.cancelled=true;break;}
                index++;
                try {
                    if(!Document(item.path))throw new InvalidDataException("Неподдерживаемый тип документа.");
                    string name=Path.GetFileName(item.path);
                    if(name.Length>140)name=item.id+Path.GetExtension(name);
                    string dest=Path.Combine(dir,index.ToString("D4")+"_"+name);
                    Restore(Recovery,item.id,dest);
                    summary.restored++;
                } catch(Exception e){summary.failed++;if(summary.firstError==null)summary.firstError=e.Message;}
                if(index==1 || index%8==0 || index==docs.Count)progress(index,docs.Count);
            }
            return summary;
        }
        public static void Forget(string kind,string id)
        {
            Metadata(kind,id);
            File.Delete(Location(kind,id));
        }
    }
}
