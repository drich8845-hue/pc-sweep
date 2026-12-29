using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace PcSweep
{
    /// <summary>Runs the real scan and delete code on a throwaway tree: Tests.exe &lt;empty work folder&gt;</summary>
    public static class Tests
    {
        static int failed;
        static string box;
        static void Check(bool ok, string what) { Console.WriteLine((ok ? "ok    " : "FAIL  ") + what); if (!ok) failed++; }
        static string Make(string rel, int days, int kb)
        {
            string p = Path.Combine(box, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(p));
            File.WriteAllBytes(p, new byte[kb * 1024]);
            var t = DateTime.Now.AddDays(-days);
            File.SetCreationTime(p, t); File.SetLastWriteTime(p, t); File.SetLastAccessTime(p, t);
            return p;
        }
        static void AgeDir(string rel, int days) { var t = DateTime.Now.AddDays(-days); string p = Path.Combine(box, rel); Directory.SetCreationTime(p, t); Directory.SetLastWriteTime(p, t); }

        /// <summary>Scans the real drives and prints totals. Deletes nothing.</summary>
        static int DryRun()
        {
            var sw = Stopwatch.StartNew();
            var env = ScanEnv.Real(DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.Name).ToList());
            var r = new Scanner(env, CancellationToken.None, null).Run();
            Console.WriteLine(r.FilesChecked.ToString("N0") + " files in " + sw.Elapsed.TotalSeconds.ToString("0") + " s; need admin: " + string.Join(", ", r.NeedAdmin));
            foreach (var g in r.Junk.Concat(r.Unused).GroupBy(i => i.Category))
                Console.WriteLine(g.Key.Name + ": " + g.Count() + " items, " + Format.Size(g.Sum(i => i.Size)) + ", ticked " + g.Count(i => i.Checked) + ", would be refused " + g.Count(i => Safety.Refuse(i, env) != null));
            return 0;
        }

        static ScanEnv BuildTree()
        {
            if (Directory.Exists(box)) throw new Exception("Work folder already exists: " + box);
            Make(@"local\Temp\old.tmp", 5, 10); Make(@"local\Temp\fresh.tmp", 0, 10);
            Make(@"local\Temp\oldfolder\a\one.bin", 5, 300); Make(@"local\Temp\oldfolder\two.bin", 5, 200);
            Make(@"local\Temp\mixed\old.bin", 5, 10); Make(@"local\Temp\mixed\new.bin", 0, 10);
            Make(@"local\Temp\linked\x.bin", 5, 1);
            Make(@"local\Google\Chrome\User Data\Default\Cache\data_1", 1, 4000);
            Make(@"local\Google\Chrome\User Data\Default\Login Data", 100, 40);
            Make(@"local\D3DSCache\s\shader.bin", 3, 900);
            Make(@"local\CrashDumps\app.dmp", 9, 2000);
            Make(@"win\Temp\w.log", 5, 10); Make(@"win\System32\kernel.tmp", 500, 2000);
            Make(@"data\Microsoft\Windows\WER\ReportArchive\r1\Report.wer", 9, 20);
            Make(@"drive\Users\me\Downloads\setup.exe", 400, 60 * 1024); Make(@"drive\Users\me\Downloads\movie.mkv", 800, 90 * 1024);
            Make(@"drive\Users\me\Downloads\recent.zip", 3, 12 * 1024); Make(@"drive\Users\me\Documents\report.docx.tmp", 30, 4);
            Make(@"drive\Users\me\Pictures\trip.psd", 300, 20 * 1024); Make(@"drive\Users\me\AppData\Local\app\big.zip", 900, 12 * 1024);
            Make(@"drive\Program Files\App\big.zip", 900, 12 * 1024); Make(@"drive\Windows\big.zip", 900, 12 * 1024);
            Make(@"drive\OneDrive - Work\big.zip", 900, 12 * 1024); Make(@"drive\Tools\tool.exe", 900, 12 * 1024); Make(@"drive\Tools\tool.dll", 900, 10); Make(@"drive\Tools\data.zip", 900, 12 * 1024);
            Make(@"outside\precious.txt", 900, 5);
            foreach (var d in new[] { @"local\Temp\oldfolder\a", @"local\Temp\oldfolder", @"local\Temp\mixed", @"data\Microsoft\Windows\WER\ReportArchive\r1" }) AgeDir(d, 5);
            // A junction inside a temp folder that points at files which must survive.
            var j = Process.Start(new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + Path.Combine(box, @"local\Temp\linked\jump") + "\" \"" + Path.Combine(box, "outside") + "\"") { UseShellExecute = false, RedirectStandardOutput = true }); j.WaitForExit();
            AgeDir(@"local\Temp\linked", 5);
            var e = new ScanEnv { WindowsDir = Path.Combine(box, "win"), ProgramData = Path.Combine(box, "data"), UseRecycleBin = false };
            e.LocalAppData.Add(Path.Combine(box, "local")); e.RoamingAppData.Add(Path.Combine(box, "roaming")); e.Drives.Add(Path.Combine(box, "drive"));
            e.Protected.Add(e.WindowsDir);
            return e;
        }

        [STAThread]
        public static int Main(string[] args)
        {
            if (args[0] == "--dry-run") return DryRun();
            box = Path.GetFullPath(args[0]);
            Log.FilePath = Path.Combine(box, "activity.log");
            ScanTimes.FilePath = Path.Combine(box, "malware-scans.txt");
            var env = BuildTree();
            var r = new Scanner(env, CancellationToken.None, null).Run();
            Func<IEnumerable<Item>, string, Item> find = (l, end) => l.FirstOrDefault(i => i.Path.EndsWith(end));

            Check(find(r.Junk, "old.tmp") != null, "old temp file found");
            Check(find(r.Junk, "fresh.tmp") == null, "temp file from today left out");
            Check(find(r.Junk, "oldfolder") != null && find(r.Junk, "oldfolder").Size == 500 * 1024, "old temp folder found with full size");
            Check(find(r.Junk, "mixed") == null, "temp folder with a recent file left out");
            Check(find(r.Junk, @"Default\Cache") != null && find(r.Junk, "Login Data") == null, "browser cache found, logins not");
            Check(find(r.Junk, "app.dmp") != null && find(r.Junk, "r1") != null && find(r.Junk, "w.log") != null, "crash dumps, reports and Windows temp found");
            Check(find(r.Junk, "kernel.tmp") == null, "nothing from the rest of the Windows folder");
            var stray = find(r.Junk, "report.docx.tmp");
            Check(stray != null && !stray.Checked, "stray .tmp found but not ticked");
            Check(string.Join(",", r.Unused.Select(i => i.Name).OrderBy(n => n)) == "movie.mkv,setup.exe,trip.psd", "unused = the three old user files only: " + string.Join(",", r.Unused.Select(i => i.Name)));
            Check(r.Unused.All(i => !i.Checked), "no unused file is ticked");

            Check(Safety.Refuse(new Item { Path = @"C:\", Kind = ItemKind.Folder }, env) != null, "refuses a drive root");
            Check(Safety.Refuse(new Item { Path = Path.Combine(box, @"drive\Windows\big.zip"), Kind = ItemKind.File }, env) != null, "refuses a file in Windows");
            Check(Safety.Refuse(new Item { Path = Path.Combine(box, @"outside\precious.txt"), Kind = ItemKind.File }, env) != null, "refuses a file outside the drives");
            Check(Safety.Refuse(new Item { Path = Path.Combine(box, @"local\Temp"), Root = Path.Combine(box, @"local\Temp"), Kind = ItemKind.Folder }, env) != null, "refuses the temp folder itself");
            Check(Safety.Refuse(new Item { Path = Path.Combine(box, @"local\Temp\linked\jump\precious.txt"), Root = Path.Combine(box, @"local\Temp"), Kind = ItemKind.File }, env) != null, "refuses a path through a junction");

            var o = Remover.Remove(find(r.Junk, "oldfolder"), false, env);
            Check(o.Done && o.Bytes == 500 * 1024 && !Directory.Exists(Path.Combine(box, @"local\Temp\oldfolder")), "folder deleted, bytes counted");
            o = Remover.Remove(find(r.Junk, "linked"), false, env);
            Check(o.Done && File.Exists(Path.Combine(box, @"outside\precious.txt")), "junction removed, its target untouched");
            o = Remover.Remove(find(r.Junk, "D3DSCache"), false, env);
            Check(o.Done && Directory.Exists(Path.Combine(box, @"local\D3DSCache")) && !Directory.EnumerateFileSystemEntries(Path.Combine(box, @"local\D3DSCache")).Any(), "cache emptied, folder kept");
            var chrome = find(r.Junk, @"Default\Cache"); chrome.BlockingProcess = Process.GetCurrentProcess().ProcessName;
            o = Remover.Remove(chrome, false, env);
            Check(!o.Done && File.Exists(Path.Combine(chrome.Path, "data_1")), "cache of a running browser kept: " + o.Problem);
            var psd = find(r.Unused, "trip.psd"); File.AppendAllText(psd.Path, "edit");
            Check(!Remover.Remove(psd, false, env).Done && File.Exists(psd.Path), "file edited after the scan kept");
            var dmp = find(r.Junk, "app.dmp");
            using (File.Open(dmp.Path, FileMode.Open, FileAccess.Read, FileShare.Read)) o = Remover.Remove(dmp, false, env);
            Check(!o.Done && File.Exists(dmp.Path), "locked file reported, not hidden: " + o.Problem);
            var old = find(r.Junk, "old.tmp"); File.SetAttributes(old.Path, FileAttributes.ReadOnly);
            Check(Remover.Remove(old, false, env).Done && !File.Exists(old.Path), "read-only temp file deleted");
            Check(Remover.Remove(stray, true, env).Done && !File.Exists(stray.Path), "file moved to the Recycle Bin");

            var t = Defender.Parse("Scan starting...\r\nThreat                  : Virus:DOS/EICAR_Test_File\r\nResources               : 2 total\r\n    containerfile       : C:\\d\\a.zip\r\n    file                : C:\\d\\a.zip->eicar.com\r\nThreat : Trojan:Win32/X\r\n    file : C:\\d\\b c.exe\r\n");
            Check(t.Count == 2 && t[0].Path == @"C:\d\a.zip" && t[1].Name == "Trojan:Win32/X" && t[1].Path == @"C:\d\b c.exe", "Defender report parsed");
            var ds = Defender.Scan(new[] { Path.Combine(box, "outside"), box + "\\" }, CancellationToken.None, null);
            Check(ds.Error == null && ds.Threats.Count == 0, "live Defender scan of clean folders " + ds.Error);
            ds = Defender.Scan(new[] { Path.Combine(box, "missing") }, CancellationToken.None, null);
            Check(ds.Error != null, "failed Defender scan is an error, not 'clean': " + ds.Error);

            var after = find(new Scanner(env, CancellationToken.None, null).Run().Unused, "movie.mkv");
            Check(after != null && after.OpenedUnknown && after.LastUsedText.StartsWith("changed "), "unused file still found after a malware scan touched it");

            Pictures(env);
            Console.WriteLine(failed == 0 ? "ALL PASSED" : failed + " FAILED");
            return failed;
        }

        static void Pictures(ScanEnv env)
        {
            Ui.CreateApp();
            Program.SupportUrl = "https://example.com/";
            var v = new MainView();
            v.Window.WindowStartupLocation = WindowStartupLocation.Manual; v.Window.Left = -6000; v.Window.ShowInTaskbar = false; v.Window.ShowActivated = false;
            v.Window.Show();
            Snap(v.Window, "1-start");
            var r = new ScanResult();
            string[] apps = { "chrome_installer", "vs_setup", "npm-7c1f", "Adobe_logs", "msi4a2.tmp", "pip-unpack" };
            for (int i = 0; i < 3000; i++) r.Junk.Add(new Item { Path = @"C:\Users\me\AppData\Local\Temp\" + apps[i % 6] + i, Kind = i % 3 == 0 ? ItemKind.File : ItemKind.Folder, Size = 90000000L / (i + 1) * 9, LastUsed = DateTime.Now.AddDays(-i % 200 - 2), Category = Scanner.Temp, Checked = i != 2 });
            r.Junk.Add(new Item { Path = @"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Cache", Kind = ItemKind.FolderContents, Size = 1900000000, LastUsed = DateTime.Now, Category = Scanner.Browser, BlockingProcess = "chrome", BlockingName = "Google Chrome", Checked = true });
            r.Junk.Add(new Item { Path = @"C:\", Kind = ItemKind.RecycleBin, Size = 2300000000, Files = 84, Category = Scanner.Bin });
            var real = new Scanner(env, CancellationToken.None, null).Run();
            r.Unused = real.Unused; r.NeedAdmin.Add(@"C:\Windows\Temp");
            for (int i = 0; i < 12; i++) r.Unused.Add(new Item { Path = @"C:\Users\me\Videos\Holiday footage part " + (i + 1) + ".mp4", Kind = ItemKind.File, Size = 2400000000L / (i + 1), LastUsed = DateTime.Now.AddDays(-300 - i * 40), Category = r.Unused.First(x => x.Name == "movie.mkv").Category });
            v.ShowResults(r, env);
            Snap(v.Window, "2-overview");
            v.Junk.Expand(Scanner.Temp); v.Junk.Expand(Scanner.Browser); r.Junk[1].Status = "2 files are in use or locked";
            v.Go("Junk"); Snap(v.Window, "3-junk");
            Check(v.Junk.Selected().Count == 3000, "only ticked rows are selected");
            ((TextBox)v.Junk.Root.FindName("Search")).Text = "npm";
            Check(v.Junk.Selected().Count == 499, "rows hidden by the search are never part of the selection: " + v.Junk.Selected().Count);
            ((TextBox)v.Junk.Root.FindName("Search")).Text = "";
            v.Unused.Expand(r.Unused.Last().Category); r.Unused.Last().Checked = true; r.Unused[r.Unused.Count - 3].Checked = true;
            v.Go("Unused"); Snap(v.Window, "4-unused");
            v.Window.Width = 900; v.Window.Height = 600; Snap(v.Window, "5-unused-small"); v.Window.Width = 1120; v.Window.Height = 740;
            v.ShowThreats(new DefenderScan { Threats = Defender.Parse("Threat : Trojan:Win32/Example.A\nfile : C:\\Users\\me\\Downloads\\free-game-crack.exe\nThreat : Adware:Win32/Sample\nfile : C:\\Users\\me\\AppData\\Local\\Temp\\toolbar.exe") }, "Quick scan");
            v.Go("Malware"); Snap(v.Window, "6-malware");
            var sel = v.Unused.Selected(); sel.Add(r.Junk.Last());
            var w = v.BuildDeleteConfirm(sel);
            w.WindowStartupLocation = WindowStartupLocation.Manual; w.Left = -6000; w.ShowActivated = false; w.Show(); Snap(w, "7-confirm"); w.Close();
            v.Window.Close();
        }

        static void Snap(Window w, string name)
        {
            w.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
            var c = (FrameworkElement)w.Content;
            var bmp = new RenderTargetBitmap((int)(c.ActualWidth + c.Margin.Left + c.Margin.Right), (int)(c.ActualHeight + c.Margin.Top + c.Margin.Bottom), 96, 96, PixelFormats.Pbgra32);
            var bg = new DrawingVisual(); using (var d = bg.RenderOpen()) d.DrawRectangle(w.Background, null, new Rect(0, 0, bmp.Width, bmp.Height));
            bmp.Render(bg); bmp.Render(c);
            var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(bmp));
            using (var f = File.Create(Path.Combine(box, name + ".png"))) enc.Save(f);
        }
    }
}
