using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;

namespace PcSweep
{
    public enum ItemKind { File, Folder, FolderContents, RecycleBin }

    /// <summary>A category of findings, such as "Temporary files".</summary>
    public class Category
    {
        public string Name;
        public string Note;
        /// <summary>Regenerable data that is ticked for the user. Everything else starts unticked.</summary>
        public bool Preselect;
        public Category(string name, string note, bool preselect) { Name = name; Note = note; Preselect = preselect; }
    }

    /// <summary>One row the user can tick: a file, a folder, a cache folder's contents, or a Recycle Bin.</summary>
    public class Item : INotifyPropertyChanged
    {
        public string Path { get; set; }
        /// <summary>The known junk folder this came from. Null for files found by walking a drive.</summary>
        public string Root;
        public ItemKind Kind;
        public long Size { get; set; }
        public int Files;
        public DateTime LastUsed;
        public DateTime LastWrite;
        /// <summary>The last-opened date was overwritten by a malware scan, so LastUsed is the last-changed date.</summary>
        public bool OpenedUnknown;
        public Category Category;
        /// <summary>Anything written more recently than this is left alone, at scan time and again at delete time.</summary>
        public TimeSpan MinAge;
        public string BlockingProcess;
        public string BlockingName;

        bool isChecked;
        string status = "";
        public static bool SuspendNotify;
        public static event Action<Item> CheckedChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        public bool Checked
        {
            get { return isChecked; }
            set
            {
                if (isChecked == value) return;
                isChecked = value;
                Raise("Checked");
                if (!SuspendNotify && CheckedChanged != null) CheckedChanged(this);
            }
        }
        public string Status { get { return status; } set { status = value; Raise("Status"); Raise("HasStatus"); } }
        public bool HasStatus { get { return !string.IsNullOrEmpty(status); } }
        void Raise(string n) { if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs(n)); }

        public string Name
        {
            get
            {
                if (Kind == ItemKind.RecycleBin) return "Recycle Bin (" + Path + ")";
                if (Kind == ItemKind.FolderContents && BlockingName != null) return BlockingName + " \u2013 " + System.IO.Path.GetFileName(Path);
                return System.IO.Path.GetFileName(Path);
            }
        }
        public string Location { get { return Kind == ItemKind.RecycleBin ? Files.ToString("N0") + " deleted items" : Kind == ItemKind.FolderContents ? Path : System.IO.Path.GetDirectoryName(Path); } }
        public string SizeText { get { return Format.Size(Size); } }
        public string LastUsedText { get { return LastUsed == DateTime.MinValue ? "" : (OpenedUnknown ? "changed " : "") + LastUsed.ToString("d MMM yyyy"); } }
        public string Glyph { get { return Kind == ItemKind.File ? "\uE8A5" : Kind == ItemKind.RecycleBin ? "\uE74D" : "\uE8B7"; } }
    }

    public static class Format
    {
        public static string Size(long b)
        {
            if (b < 1024) return b + " B";
            string[] u = { "KB", "MB", "GB", "TB" };
            double v = b; int i = -1;
            while (v >= 1024 && i < 3) { v /= 1024; i++; }
            return v.ToString(v >= 100 ? "0" : "0.0") + " " + u[i];
        }
        public static string Count(int n, string one, string many) { return n.ToString("N0") + " " + (n == 1 ? one : many); }
    }

    /// <summary>Where to look. Tests build one that points at a dummy folder tree.</summary>
    public class ScanEnv
    {
        public List<string> LocalAppData = new List<string>();
        public List<string> RoamingAppData = new List<string>();
        public string WindowsDir;
        public string ProgramData;
        public List<string> Drives = new List<string>();
        public List<string> Protected = new List<string>();
        public bool UseRecycleBin = true;

        public static bool IsAdmin()
        {
            using (var id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        public static ScanEnv Real(IEnumerable<string> drives)
        {
            var e = new ScanEnv();
            e.WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            e.ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            e.LocalAppData.Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            e.RoamingAppData.Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            e.Drives.AddRange(drives);

            // With administrator rights, the other accounts on this PC are covered too.
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string users = Path.GetDirectoryName(profile);
            if (IsAdmin() && users != null)
            {
                try
                {
                    foreach (var d in new DirectoryInfo(users).GetDirectories())
                    {
                        if ((d.Attributes & FileAttributes.ReparsePoint) != 0 || Safety.Same(d.FullName, profile)) continue;
                        string l = Path.Combine(d.FullName, @"AppData\Local"), r = Path.Combine(d.FullName, @"AppData\Roaming");
                        if (Directory.Exists(l)) e.LocalAppData.Add(l);
                        if (Directory.Exists(r)) e.RoamingAppData.Add(r);
                    }
                }
                catch (Exception) { }
            }

            e.Protected.Add(e.WindowsDir);
            e.Protected.Add(e.ProgramData);
            foreach (var v in new[] { "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
            {
                string p = Environment.GetEnvironmentVariable(v);
                if (!string.IsNullOrEmpty(p)) e.Protected.Add(p);
            }
            return e;
        }
    }

    public static class Safety
    {
        // Never entered on any drive, so a second Windows installation is covered as well.
        static readonly HashSet<string> RootNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "Windows", "Windows.old", "Program Files", "Program Files (x86)", "ProgramData", "Recovery", "PerfLogs",
            "MSOCache", "Config.Msi", "System Volume Information", "Boot", "EFI", "Drivers" };
        // App data, game libraries, developer folders and cloud-synced folders (deleting there deletes the cloud copy).
        static readonly HashSet<string> AnyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "AppData", "Application Data", "Local Settings", "node_modules", "WindowsApps", "XboxGames", "steamapps", "SteamLibrary",
            "Epic Games", "GOG Games", "Riot Games", "Dropbox", "Google Drive", "My Drive", "iCloudDrive", "iCloud Drive" };

        static string Trim(string p) { return p.TrimEnd('\\'); }
        public static bool Same(string a, string b) { return string.Equals(Trim(a), Trim(b), StringComparison.OrdinalIgnoreCase); }
        public static bool Under(string path, string root) { return path.StartsWith(Trim(root) + "\\", StringComparison.OrdinalIgnoreCase); }

        public static bool SkipFolder(string path, string drive, ScanEnv env)
        {
            string name = Path.GetFileName(Trim(path));
            if (name.StartsWith(".") || name.StartsWith("$")) return true;
            if (AnyNames.Contains(name) || name.StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase)) return true;
            if (RootNames.Contains(name) && Same(Path.GetDirectoryName(Trim(path)) ?? "", drive)) return true;
            return env.Protected.Any(p => Same(p, path) || Under(path, p));
        }

        static bool IsLink(string p) { return (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0; }

        /// <summary>The last check before anything is removed. Returns a reason to refuse, or null.</summary>
        public static string Refuse(Item item, ScanEnv env)
        {
            if (item.Kind == ItemKind.RecycleBin) return null;
            string full = Path.GetFullPath(item.Path);
            if (!Same(full, item.Path)) return "Unexpected path";
            if (Same(full, Path.GetPathRoot(full))) return "Protected location";

            // A folder swapped for a link could point the delete somewhere else.
            for (string p = item.Kind == ItemKind.File ? Path.GetDirectoryName(full) : full; p != null && !Same(p, Path.GetPathRoot(p)); p = Path.GetDirectoryName(p))
                if (IsLink(p)) return "Contains a redirected folder";

            if (item.Root != null)
            {
                bool ok = item.Kind == ItemKind.FolderContents ? Same(full, item.Root) || Under(full, item.Root) : Under(full, item.Root);
                return ok ? null : "Outside the expected folder";
            }
            if (item.Kind != ItemKind.File) return "Protected location";
            string drive = env.Drives.FirstOrDefault(d => Under(full, d));
            if (drive == null) return "Outside the scanned drives";
            for (string p = Path.GetDirectoryName(full); p != null && !Same(p, drive); p = Path.GetDirectoryName(p))
                if (SkipFolder(p, drive, env)) return "Protected location";
            return null;
        }
    }

    /// <summary>
    /// When malware scans ran. Defender reading a file updates its last-opened date, which would make
    /// every file look recently used, so opened dates that fall inside a scan are ignored.
    /// </summary>
    public class ScanTimes
    {
        public static string FilePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PC Sweep", "malware-scans.txt");
        readonly List<DateTime[]> windows = new List<DateTime[]>();

        public static void Mark(bool start)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
                File.AppendAllText(FilePath, (start ? "S " : "E ") + DateTime.UtcNow.Ticks + Environment.NewLine);
            }
            catch (Exception) { }
        }
        public static ScanTimes Load()
        {
            var s = new ScanTimes();
            try
            {
                if (!File.Exists(FilePath)) return s;
                foreach (var line in File.ReadAllLines(FilePath))
                {
                    var t = new DateTime(long.Parse(line.Substring(2)), DateTimeKind.Utc).ToLocalTime();
                    // A scan with no recorded end (the app was closed) is assumed to have run for up to six hours.
                    if (line[0] == 'S') s.windows.Add(new[] { t.AddSeconds(-2), t.AddHours(6) });
                    else if (s.windows.Count > 0) s.windows[s.windows.Count - 1][1] = t.AddMinutes(1);
                }
            }
            catch (Exception) { }
            return s;
        }
        public bool Covers(DateTime t) { return windows.Any(w => t >= w[0] && t <= w[1]); }
    }

    public class ScanResult
    {
        public List<Item> Junk = new List<Item>();
        public List<Item> Unused = new List<Item>();
        public int FilesChecked;
        /// <summary>Known junk folders that could not be read without administrator rights.</summary>
        public List<string> NeedAdmin = new List<string>();
    }

    public class Scanner
    {
        public static readonly Category Temp = new Category("Temporary files", "Left behind by apps and installers. Anything touched in the last 24 hours is left out.", true);
        public static readonly Category Browser = new Category("Browser caches", "Saved copies of web pages. Passwords, history and logins are not touched.", true);
        public static readonly Category Apps = new Category("App caches", "Rebuilt automatically the next time each app opens.", true);
        public static readonly Category Reports = new Category("Crash dumps and error reports", "Only useful if you are diagnosing a crash.", true);
        public static readonly Category Update = new Category("Windows Update downloads", "Installer files older than 10 days. Windows downloads them again if needed.", false);
        public static readonly Category Bin = new Category("Recycle Bin", "Emptying it is permanent.", false);
        public static readonly Category Stray = new Category("Stray temporary files on your drives", "Look like leftovers by name, found outside the usual temp folders. Check before deleting.", false);

        static readonly Dictionary<string, Category> Types = new Dictionary<string, Category>(StringComparer.OrdinalIgnoreCase);
        static readonly Category Other = new Category("Other files", "Types PC Sweep does not recognise. Check before deleting.", false);
        static readonly HashSet<string> NeverUnused = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".dll", ".sys", ".ocx", ".drv", ".lnk", ".ini", ".pst", ".ost", ".kdbx", ".pfx", ".key", ".wallet", ".vhd", ".vhdx", ".vmdk", ".vdi" };

        static void Add(string name, string exts)
        {
            var c = new Category(name, "Not opened or changed in the period chosen above.", false);
            foreach (var e in exts.Split(' ')) Types[e] = c;
        }
        static Scanner()
        {
            Add("Installers", ".exe .msi .msix .appx .msixbundle .appxbundle .apk");
            Add("Archives and disk images", ".zip .rar .7z .tar .gz .bz2 .xz .iso .img .cab");
            Add("Videos", ".mp4 .mkv .avi .mov .wmv .webm .m4v .mpg .mpeg .ts .flv");
            Add("Pictures", ".jpg .jpeg .png .gif .bmp .tif .tiff .webp .heic .raw .cr2 .nef .arw .dng .psd .psb");
            Add("Audio", ".mp3 .wav .flac .aac .m4a .ogg .wma .aiff");
            Add("Documents", ".pdf .doc .docx .xls .xlsx .ppt .pptx .txt .csv .rtf .odt .epub");
        }

        readonly ScanEnv env;
        readonly CancellationToken ct;
        readonly Action<string, int> progress;
        readonly DateTime now = DateTime.Now;
        readonly ScanResult result = new ScanResult();
        readonly Stopwatch tick = Stopwatch.StartNew();
        readonly ScanTimes scanTimes = ScanTimes.Load();

        public Scanner(ScanEnv env, CancellationToken ct, Action<string, int> progress) { this.env = env; this.ct = ct; this.progress = progress; }

        void Report(string where)
        {
            ct.ThrowIfCancellationRequested();
            if (progress != null && tick.ElapsedMilliseconds > 120) { tick.Restart(); progress(where, result.FilesChecked); }
        }

        public ScanResult Run()
        {
            foreach (var l in env.LocalAppData)
            {
                Children(Path.Combine(l, "Temp"), Temp, TimeSpan.FromHours(24));
                Children(Path.Combine(l, "CrashDumps"), Reports, TimeSpan.FromDays(1));
                Children(Path.Combine(l, @"Microsoft\Windows\WER\ReportArchive"), Reports, TimeSpan.FromDays(1));
                Children(Path.Combine(l, @"Microsoft\Windows\WER\ReportQueue"), Reports, TimeSpan.FromDays(1));
                Chromium(Path.Combine(l, @"Google\Chrome\User Data"), "chrome", "Google Chrome");
                Chromium(Path.Combine(l, @"Microsoft\Edge\User Data"), "msedge", "Microsoft Edge");
                Chromium(Path.Combine(l, @"BraveSoftware\Brave-Browser\User Data"), "brave", "Brave");
                foreach (var p in SubDirs(Path.Combine(l, @"Mozilla\Firefox\Profiles")))
                    Cache(Path.Combine(p, "cache2"), Browser, "firefox", "Firefox");
                Cache(Path.Combine(l, "D3DSCache"), Apps, null, null);
            }
            foreach (var r in env.RoamingAppData)
                foreach (var a in new[] { new[] { "discord", "Discord", "Discord" }, new[] { "Slack", "slack", "Slack" }, new[] { "Code", "Code", "VS Code" } })
                    foreach (var c in new[] { "Cache", "Code Cache", "GPUCache" })
                        Cache(Path.Combine(r, a[0], c), Apps, a[1], a[2]);

            Children(Path.Combine(env.WindowsDir, "Temp"), Temp, TimeSpan.FromHours(24));
            Children(Path.Combine(env.WindowsDir, "Minidump"), Reports, TimeSpan.FromDays(1));
            Children(Path.Combine(env.WindowsDir, "LiveKernelReports"), Reports, TimeSpan.FromDays(1));
            Children(Path.Combine(env.WindowsDir, @"SoftwareDistribution\Download"), Update, TimeSpan.FromDays(10));
            Children(Path.Combine(env.ProgramData, @"Microsoft\Windows\WER\ReportArchive"), Reports, TimeSpan.FromDays(1));
            Children(Path.Combine(env.ProgramData, @"Microsoft\Windows\WER\ReportQueue"), Reports, TimeSpan.FromDays(1));

            foreach (var d in env.Drives)
            {
                if (env.UseRecycleBin)
                {
                    long size; int count;
                    if (Shell.QueryBin(d, out size, out count) && count > 0)
                        result.Junk.Add(new Item { Path = d, Kind = ItemKind.RecycleBin, Size = size, Files = count, Category = Bin });
                }
                WalkDrive(d);
            }
            foreach (var i in result.Junk) i.Checked = i.Category.Preselect;
            return result;
        }

        static IEnumerable<string> SubDirs(string p)
        {
            try { return Directory.Exists(p) ? Directory.GetDirectories(p) : new string[0]; }
            catch (Exception) { return new string[0]; }
        }

        void Chromium(string userData, string process, string name)
        {
            foreach (var profile in SubDirs(userData))
            {
                string n = Path.GetFileName(profile);
                if (n != "Default" && !n.StartsWith("Profile ")) continue;
                foreach (var c in new[] { "Cache", "Code Cache", "GPUCache" }) Cache(Path.Combine(profile, c), Browser, process, name);
            }
        }

        void Cache(string path, Category cat, string process, string name)
        {
            if (!Directory.Exists(path)) return;
            var m = Measure(path);
            if (m.Files == 0) return;
            result.Junk.Add(new Item { Path = path, Root = path, Kind = ItemKind.FolderContents, Size = m.Size, Files = m.Files, LastUsed = m.Newest, Category = cat, BlockingProcess = process, BlockingName = name });
        }

        /// <summary>Each direct child of a known junk folder becomes one row.</summary>
        void Children(string root, Category cat, TimeSpan minAge)
        {
            FileSystemInfo[] kids;
            try
            {
                if (!Directory.Exists(root)) return;
                kids = new DirectoryInfo(root).GetFileSystemInfos();
            }
            catch (UnauthorizedAccessException) { result.NeedAdmin.Add(root); return; }
            catch (Exception) { return; }

            DateTime cutoff = now - minAge;
            foreach (var k in kids)
            {
                Report(k.FullName);
                if ((k.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                var item = new Item { Path = k.FullName, Root = root, Category = cat, MinAge = minAge };
                var f = k as FileInfo;
                try
                {
                    if (f != null)
                    {
                        result.FilesChecked++;
                        item.Kind = ItemKind.File; item.Size = f.Length; item.Files = 1;
                        item.LastUsed = item.LastWrite = Max(f.LastWriteTime, f.CreationTime);
                    }
                    else
                    {
                        var m = Measure(k.FullName);
                        item.Kind = ItemKind.Folder; item.Size = m.Size; item.Files = m.Files;
                        item.LastUsed = m.Newest;
                    }
                }
                catch (IOException) { continue; }
                if (item.LastUsed <= cutoff) result.Junk.Add(item);
            }
        }

        struct Total { public long Size; public int Files; public DateTime Newest; }

        Total Measure(string folder)
        {
            var t = new Total();
            t.Newest = Newest(folder, ct, (f) => { t.Size += f.Length; t.Files++; result.FilesChecked++; Report(f.FullName); });
            return t;
        }

        /// <summary>Visits every file below a folder without following links; returns the latest write or creation time seen.</summary>
        public static DateTime Newest(string folder, CancellationToken ct, Action<FileInfo> visit)
        {
            var top = new DirectoryInfo(folder);
            DateTime newest = Max(top.CreationTime, top.LastWriteTime);
            var stack = new Stack<DirectoryInfo>();
            stack.Push(top);
            while (stack.Count > 0)
            {
                ct.ThrowIfCancellationRequested();
                FileSystemInfo[] kids;
                try { kids = stack.Pop().GetFileSystemInfos(); } catch (OperationCanceledException) { throw; } catch (Exception) { continue; }
                foreach (var k in kids)
                {
                    if ((k.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    newest = Max(newest, Max(k.LastWriteTime, k.CreationTime));
                    var f = k as FileInfo;
                    if (f == null) stack.Push((DirectoryInfo)k); else if (visit != null) visit(f);
                }
            }
            return newest;
        }

        static DateTime Max(DateTime a, DateTime b) { return a > b ? a : b; }

        static readonly Regex StrayName = new Regex(@"(\.(tmp|temp|crdownload|partial|dmp|mdmp)$)|(^FILE\d{4}\.CHK$)|(^Thumbs\.db$)|(^~\$.+\.(docx?|xlsx?|pptx?)$)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        // Offline, or stored in the cloud and only downloaded when opened.
        const int CloudOnly = 0x1000 | 0x40000 | 0x400000;

        void WalkDrive(string drive)
        {
            var stack = new Stack<string>();
            stack.Push(drive);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                Report(dir);
                FileSystemInfo[] kids;
                try { kids = new DirectoryInfo(dir).GetFileSystemInfos(); } catch (Exception) { continue; }
                if (LooksLikeProgram(dir, drive, kids)) continue;
                foreach (var k in kids)
                {
                    if ((k.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    var f = k as FileInfo;
                    if (f == null)
                    {
                        if ((k.Attributes & FileAttributes.Hidden) == 0 && !Safety.SkipFolder(k.FullName, drive, env)) stack.Push(k.FullName);
                        continue;
                    }
                    result.FilesChecked++;
                    try { Consider(f); } catch (IOException) { } catch (ArgumentException) { }
                }
            }
        }

        /// <summary>A folder holding both .exe and .dll files is an installed or portable program; its files belong together.</summary>
        static bool LooksLikeProgram(string dir, string drive, FileSystemInfo[] kids)
        {
            string n = Path.GetFileName(dir.TrimEnd('\\'));
            if (Safety.Same(dir, drive) || n.Equals("Downloads", StringComparison.OrdinalIgnoreCase) || n.Equals("Desktop", StringComparison.OrdinalIgnoreCase) || n.Equals("Documents", StringComparison.OrdinalIgnoreCase)) return false;
            return kids.Any(k => k is FileInfo && k.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                && kids.Any(k => k is FileInfo && k.Name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase));
        }

        void Consider(FileInfo f)
        {
            if ((f.Attributes & FileAttributes.System) != 0 && !f.Name.Equals("Thumbs.db", StringComparison.OrdinalIgnoreCase)) return;
            if (((int)f.Attributes & CloudOnly) != 0) return;
            DateTime changed = Max(f.LastWriteTime, f.CreationTime);
            bool unknown = scanTimes.Covers(f.LastAccessTime);
            DateTime used = unknown ? changed : Max(changed, f.LastAccessTime);
            var item = new Item { Path = f.FullName, Kind = ItemKind.File, Size = f.Length, Files = 1, LastUsed = used, LastWrite = f.LastWriteTime, OpenedUnknown = unknown };

            if (StrayName.IsMatch(f.Name))
            {
                item.LastUsed = changed; item.OpenedUnknown = false; item.MinAge = TimeSpan.FromDays(7); item.Category = Stray;
                if (changed < now - item.MinAge) result.Junk.Add(item);
                return;
            }
            if (f.Length < 1024 * 1024 || used > now.AddDays(-90) || (f.Attributes & FileAttributes.Hidden) != 0 || NeverUnused.Contains(f.Extension)) return;
            // A lone .exe elsewhere is probably a program in use, not a leftover installer.
            string parent = Path.GetFileName(f.DirectoryName ?? "");
            if (f.Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) && !parent.Equals("Downloads", StringComparison.OrdinalIgnoreCase) && !parent.Equals("Desktop", StringComparison.OrdinalIgnoreCase)) return;
            Category c;
            item.Category = Types.TryGetValue(f.Extension, out c) ? c : Other;
            result.Unused.Add(item);
        }

        /// <summary>False when Windows is set not to record when files are opened.</summary>
        public static bool TracksLastOpened()
        {
            try
            {
                object v = Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsDisableLastAccessUpdate", 0);
                return (Convert.ToInt32(v) & 1) == 0;
            }
            catch (Exception) { return true; }
        }
    }

    public class Outcome
    {
        public long Bytes;
        public int Skipped;
        public string Problem;
        public bool Done { get { return Problem == null; } }
    }

    public static class Remover
    {
        /// <summary>Removes one item the user confirmed, re-checking it first because time has passed since the scan.</summary>
        public static Outcome Remove(Item item, bool toBin, ScanEnv env)
        {
            var o = new Outcome();
            try
            {
                if (item.Kind == ItemKind.RecycleBin) { EmptyBin(item, o); return o; }
                bool exists = item.Kind == ItemKind.File ? File.Exists(item.Path) : Directory.Exists(item.Path);
                if (!exists) return o;
                o.Problem = Safety.Refuse(item, env);
                if (o.Problem != null) return o;
                if (item.BlockingProcess != null && Process.GetProcessesByName(item.BlockingProcess).Length > 0)
                { o.Problem = "Close " + item.BlockingName + " first"; return o; }

                if (item.Kind == ItemKind.File)
                {
                    var f = new FileInfo(item.Path);
                    if (f.Length != item.Size || (item.Root == null && f.LastWriteTime != item.LastWrite)) { o.Problem = "Changed since the scan"; return o; }
                    if (toBin) Recycle(item.Path, f.Length, o); else DeleteFile(f, DateTime.MaxValue, o);
                }
                else
                {
                    DateTime cutoff = item.MinAge > TimeSpan.Zero ? DateTime.Now - item.MinAge : DateTime.MaxValue;
                    if (Scanner.Newest(item.Path, CancellationToken.None, null) > cutoff) { o.Problem = "In use since the scan"; return o; }
                    var top = new DirectoryInfo(item.Path);
                    if (!toBin) DeleteTree(top, item.Kind == ItemKind.FolderContents, cutoff, o);
                    else if (item.Kind == ItemKind.Folder) Recycle(item.Path, item.Size, o);
                    else foreach (var k in top.GetFileSystemInfos())
                    {
                        long size = 0;
                        if (k is FileInfo) size = ((FileInfo)k).Length;
                        else if ((k.Attributes & FileAttributes.ReparsePoint) == 0) Scanner.Newest(k.FullName, CancellationToken.None, f => size += f.Length);
                        Recycle(k.FullName, size, o);
                    }
                }
                if (o.Skipped > 0) o.Problem = Format.Count(o.Skipped, "file is", "files are") + " in use or locked";
            }
            catch (UnauthorizedAccessException) { o.Problem = "Needs administrator rights"; }
            catch (Exception e) { o.Problem = e.Message; }
            return o;
        }

        static void EmptyBin(Item item, Outcome o)
        {
            long size; int count;
            if (!Shell.QueryBin(item.Path, out size, out count)) { o.Problem = "Recycle Bin could not be read"; return; }
            // Files recycled after the scan were never shown to the user, so they must not go with the rest.
            if (count > item.Files || size > item.Size) { o.Problem = "New items were added. Scan again first"; return; }
            if (count == 0) return;
            if (Shell.EmptyBin(item.Path)) o.Bytes = size; else o.Problem = "Windows could not empty it";
        }

        static void Recycle(string path, long size, Outcome o)
        {
            if (Shell.Recycle(path) && !File.Exists(path) && !Directory.Exists(path)) o.Bytes += size; else o.Skipped++;
        }

        static void DeleteFile(FileInfo f, DateTime cutoff, Outcome o)
        {
            try
            {
                if (f.LastWriteTime > cutoff) { o.Skipped++; return; }
                long size = (f.Attributes & FileAttributes.ReparsePoint) != 0 ? 0 : f.Length;
                if ((f.Attributes & FileAttributes.ReadOnly) != 0) f.Attributes &= ~FileAttributes.ReadOnly;
                f.Delete();
                o.Bytes += size;
            }
            catch (Exception) { o.Skipped++; }
        }

        static void DeleteTree(DirectoryInfo dir, bool keepFolder, DateTime cutoff, Outcome o)
        {
            FileSystemInfo[] kids;
            try { kids = dir.GetFileSystemInfos(); } catch (Exception) { o.Skipped++; return; }
            foreach (var k in kids)
            {
                var f = k as FileInfo;
                if (f != null) DeleteFile(f, cutoff, o);
                else if ((k.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    // Removes the link itself, never what it points to.
                    try { Directory.Delete(k.FullName, false); } catch (Exception) { o.Skipped++; }
                }
                else DeleteTree((DirectoryInfo)k, false, cutoff, o);
            }
            if (keepFolder) return;
            try
            {
                if ((dir.Attributes & FileAttributes.ReadOnly) != 0) dir.Attributes &= ~FileAttributes.ReadOnly;
                dir.Delete(false);
            }
            catch (Exception) { if (o.Skipped == 0) o.Skipped++; }
        }
    }

    public static class Shell
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct FileOp { public IntPtr hwnd; public uint func; public string from; public string to; public ushort flags; public bool aborted; public IntPtr map; public string title; }
        [StructLayout(LayoutKind.Sequential)]
        struct BinInfo { public int cb; public long size; public long items; }
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SHFileOperation(ref FileOp op);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SHQueryRecycleBin(string root, ref BinInfo info);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SHEmptyRecycleBin(IntPtr hwnd, string root, uint flags);

        public static bool Recycle(string path)
        {
            // Allow undo, no confirmation (the app already asked), silent, no error boxes,
            // but still warn if Windows would delete the file outright instead of recycling it.
            var op = new FileOp { func = 3, from = path + "\0\0", flags = 0x40 | 0x10 | 0x4 | 0x400 | 0x4000 };
            return SHFileOperation(ref op) == 0 && !op.aborted;
        }
        public static bool QueryBin(string drive, out long size, out int count)
        {
            var i = new BinInfo { cb = Marshal.SizeOf(typeof(BinInfo)) };
            bool ok = SHQueryRecycleBin(drive, ref i) == 0;
            size = i.size; count = (int)Math.Min(int.MaxValue, i.items);
            return ok;
        }
        public static bool EmptyBin(string drive) { return SHEmptyRecycleBin(IntPtr.Zero, drive, 1 | 2 | 4) == 0; }
    }
}
