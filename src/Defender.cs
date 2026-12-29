using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace PcSweep
{
    public class Threat : INotifyPropertyChanged
    {
        public string Name { get; set; }
        public string Path { get; set; }
        bool isChecked = true; string status = "";
        public event PropertyChangedEventHandler PropertyChanged;
        public static event Action Changed;
        void Raise(string n) { if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs(n)); }
        public bool Checked { get { return isChecked; } set { isChecked = value; Raise("Checked"); if (Changed != null) Changed(); } }
        public string Status { get { return status; } set { status = value; Raise("Status"); Raise("HasStatus"); } }
        public bool HasStatus { get { return status != ""; } }
    }

    public class DefenderScan
    {
        public List<Threat> Threats = new List<Threat>();
        /// <summary>Set when a scan did not finish properly, so it is never mistaken for a clean result.</summary>
        public string Error;
    }

    /// <summary>Malware detection through Microsoft Defender, the antivirus engine built into Windows.</summary>
    public static class Defender
    {
        public static string FindExe()
        {
            string platform = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows Defender\Platform");
            try
            {
                if (Directory.Exists(platform))
                {
                    string best = Directory.GetDirectories(platform).Select(d => Path.Combine(d, "MpCmdRun.exe")).Where(File.Exists)
                        .OrderByDescending(p => VersionOf(p)).FirstOrDefault();
                    if (best != null) return best;
                }
            }
            catch (Exception) { }
            string inbox = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Windows Defender\MpCmdRun.exe");
            return File.Exists(inbox) ? inbox : null;
        }

        static Version VersionOf(string exe)
        {
            Version v;
            return Version.TryParse(Regex.Replace(Path.GetFileName(Path.GetDirectoryName(exe)), "-.*", ""), out v) ? v : new Version(0, 0);
        }

        // A trailing backslash would escape the closing quote.
        static string Quote(string p) { return "\"" + (p.EndsWith("\\") ? p + "\\" : p) + "\""; }

        static int Run(string args, CancellationToken ct, out string output)
        {
            string exe = FindExe();
            if (exe == null) throw new FileNotFoundException("Microsoft Defender was not found on this PC.");
            var sb = new StringBuilder();
            ScanTimes.Mark(true);
            try
            {
            using (var p = new Process())
            {
                p.StartInfo = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
                p.OutputDataReceived += (s, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.Start();
                p.BeginOutputReadLine();
                while (!p.WaitForExit(200))
                    if (ct.IsCancellationRequested) { try { p.Kill(); } catch (Exception) { } ct.ThrowIfCancellationRequested(); }
                p.WaitForExit();
                lock (sb) output = sb.ToString();
                return p.ExitCode;
            }
            }
            finally { ScanTimes.Mark(false); }
        }

        /// <summary>Looks only. DisableRemediation tells Defender to report what it finds and leave it for the user to decide.</summary>
        public static DefenderScan Scan(IEnumerable<string> paths, CancellationToken ct, Action<string> progress)
        {
            var r = new DefenderScan();
            foreach (var path in paths)
            {
                if (progress != null) progress(path);
                string text;
                int code = Run("-Scan -ScanType 3 -File " + Quote(path) + " -DisableRemediation", ct, out text);
                var found = Parse(text);
                foreach (var t in found)
                    if (!r.Threats.Any(x => Safety.Same(x.Path, t.Path))) r.Threats.Add(t);
                if (code != 0 && found.Count == 0)
                    r.Error = code == 2 && !Regex.IsMatch(text, "failed|error", RegexOptions.IgnoreCase)
                        ? "Defender reported a threat in " + path + " but gave no file name. Open Windows Security to see it."
                        : "Defender could not finish scanning " + path + ". " + LastLine(text);
            }
            return r;
        }

        static string LastLine(string text)
        {
            return text.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l != "") ?? "";
        }

        public static List<Threat> Parse(string text)
        {
            var list = new List<Threat>();
            string name = "Unknown threat";
            foreach (var raw in text.Split('\n'))
            {
                var m = Regex.Match(raw.Trim(), @"^(\w+)\s*:\s*(.+)$");
                if (!m.Success) continue;
                string key = m.Groups[1].Value.ToLowerInvariant(), value = m.Groups[2].Value.Trim();
                if (key == "threat") name = value;
                else if (key == "file" || key == "containerfile")
                {
                    // "archive.zip->inner.exe" means the threat is inside the archive.
                    int arrow = value.IndexOf("->", StringComparison.Ordinal);
                    if (arrow > 0) value = value.Substring(0, arrow);
                    if (!list.Any(t => Safety.Same(t.Path, value))) list.Add(new Threat { Name = name, Path = value });
                }
            }
            return list;
        }

        /// <summary>Has Defender quarantine the given files. Asks Windows for administrator rights when needed.</summary>
        public static void Quarantine(List<string> paths)
        {
            if (ScanEnv.IsAdmin()) { QuarantineNow(paths); return; }
            string list = Path.Combine(Path.GetTempPath(), "pcsweep-" + Guid.NewGuid().ToString("N") + ".txt");
            File.WriteAllLines(list, paths);
            try
            {
                var si = new ProcessStartInfo(System.Reflection.Assembly.GetEntryAssembly().Location, "--quarantine " + Quote(list)) { UseShellExecute = true, Verb = "runas" };
                using (var p = Process.Start(si)) p.WaitForExit();
            }
            finally { File.Delete(list); }
        }

        /// <summary>Only ever asks Defender to scan and treat a file; Defender decides whether it is a threat.</summary>
        public static void QuarantineNow(IEnumerable<string> paths)
        {
            foreach (var p in paths)
            {
                string text;
                if (File.Exists(p)) Run("-Scan -ScanType 3 -File " + Quote(p), CancellationToken.None, out text);
            }
        }
    }
}
