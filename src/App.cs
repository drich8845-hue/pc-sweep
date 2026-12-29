using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;

[assembly: AssemblyTitle("PC Sweep")]
[assembly: AssemblyProduct("PC Sweep")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]

namespace PcSweep
{
    public static class Program
    {
        /// <summary>Your donation page, starting with https://. The support button stays hidden while this is empty.</summary>
        public static string SupportUrl = "";

        [STAThread]
        public static int Main(string[] args)
        {
            // The elevated helper: hands the listed files to Defender, then exits.
            if (args.Length == 2 && args[0] == "--quarantine")
            {
                try { Defender.QuarantineNow(File.ReadAllLines(args[1])); return 0; } catch (Exception) { return 1; }
            }
            var app = Ui.CreateApp();
            app.DispatcherUnhandledException += (s, e) =>
            {
                Log.Write("Unexpected error: " + e.Exception.Message);
                MessageBox.Show("Something went wrong: " + e.Exception.Message, "PC Sweep", MessageBoxButton.OK, MessageBoxImage.Warning);
                e.Handled = true;
            };
            return app.Run(new MainView().Window);
        }
    }

    public static class Ui
    {
        public static object Load(string name)
        {
            using (var s = typeof(Ui).Assembly.GetManifestResourceStream(name)) return XamlReader.Load(s);
        }
        public static Application CreateApp()
        {
            var app = new Application();
            app.Resources = (ResourceDictionary)Load("Theme.xaml");
            return app;
        }
        public static Brush Brush(string key) { return (Brush)Application.Current.FindResource(key); }
        public static void Show(UIElement e, bool on) { e.Visibility = on ? Visibility.Visible : Visibility.Collapsed; }
        public static TextBlock Text(string text, double size, string brush, bool bold)
        {
            return new TextBlock { Text = text, FontSize = size, Foreground = Brush(brush), FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
        }
    }

    public static class Log
    {
        public static string FilePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PC Sweep", "activity.log");
        public static void Write(string line)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
                File.AppendAllText(FilePath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + line + Environment.NewLine);
            }
            catch (Exception) { }
        }
        public static string Read() { try { return File.ReadAllText(FilePath); } catch (Exception) { return ""; } }
    }

    /// <summary>The confirmation window. Nothing is deleted without going through it.</summary>
    public static class Confirm
    {
        public static Window Build(string heading, string detail, IEnumerable<string> paths, string yes, bool modes, bool preferBin, bool warnBin)
        {
            var w = (Window)Ui.Load("Confirm.xaml");
            ((TextBlock)w.FindName("Heading")).Text = heading;
            ((TextBlock)w.FindName("Detail")).Text = detail;
            ((ListBox)w.FindName("Paths")).ItemsSource = paths.ToList();
            Ui.Show((UIElement)w.FindName("Modes"), modes);
            Ui.Show((UIElement)w.FindName("BinWarning"), warnBin);
            ((RadioButton)w.FindName(preferBin ? "ToBin" : "Forever")).IsChecked = true;
            var b = (Button)w.FindName("Yes");
            b.Content = yes;
            b.Click += (s, e) => w.DialogResult = true;
            return w;
        }
        public static bool UseBin(Window w) { return ((RadioButton)w.FindName("ToBin")).IsChecked == true; }
    }

    public class GroupRow : INotifyPropertyChanged
    {
        public Category Category;
        public List<Item> Items;
        public bool Expanded;
        public Action Toggled;
        public event PropertyChangedEventHandler PropertyChanged;
        public string Name { get { return Category.Name; } }
        public string Note { get { return Category.Note; } }
        public string CountText { get { return Format.Count(Items.Count, "item", "items"); } }
        public string SizeText { get { return Format.Size(Items.Sum(i => i.Size)); } }
        public string Chevron { get { return Expanded ? "\uE70D" : "\uE76C"; } }
        public bool? Checked
        {
            get { int n = Items.Count(i => i.Checked); return n == 0 ? false : n == Items.Count ? (bool?)true : null; }
            set
            {
                Item.SuspendNotify = true;
                foreach (var i in Items) i.Checked = value == true;
                Item.SuspendNotify = false;
                Refresh();
                if (Toggled != null) Toggled();
            }
        }
        public void Refresh() { if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs("Checked")); }
    }

    class RowSelector : DataTemplateSelector
    {
        public override DataTemplate SelectTemplate(object item, DependencyObject c)
        {
            return (DataTemplate)Application.Current.FindResource(item is GroupRow ? "GroupRow" : "ItemRow");
        }
    }

    /// <summary>The list page used for both "Temp and junk" and "Unused files".</summary>
    public class ReviewPage
    {
        public readonly FrameworkElement Root;
        readonly MainView main;
        readonly bool unused;
        List<Item> all = new List<Item>();
        List<GroupRow> groups = new List<GroupRow>();
        readonly HashSet<Category> open = new HashSet<Category>();
        readonly ListBox list;
        readonly TextBox search;
        readonly ComboBox sort, age, minSize;
        string lastResult;
        bool scanned;

        T Get<T>(string n) where T : class { return (T)Root.FindName(n); }

        public ReviewPage(MainView main, bool unused)
        {
            this.main = main; this.unused = unused;
            Root = (FrameworkElement)Ui.Load("Review.xaml");
            Get<TextBlock>("Title").Text = unused ? "Unused files" : "Temp and junk";
            list = Get<ListBox>("List"); search = Get<TextBox>("Search"); sort = Get<ComboBox>("Sort"); age = Get<ComboBox>("Age"); minSize = Get<ComboBox>("MinSize");
            list.ItemTemplateSelector = new RowSelector();
            sort.ItemsSource = new[] { "Largest first", "Oldest first", "Name" }; sort.SelectedIndex = 0;
            age.ItemsSource = new[] { "3 months", "6 months", "1 year", "2 years" }; age.SelectedIndex = 1;
            minSize.ItemsSource = new[] { "1 MB", "10 MB", "50 MB", "100 MB", "500 MB" }; minSize.SelectedIndex = 1;
            Ui.Show(Get<UIElement>("AgeBox"), unused); Ui.Show(Get<UIElement>("SizeBox"), unused);

            search.TextChanged += (s, e) => Rebuild();
            foreach (var c in new[] { sort, age, minSize }) c.SelectionChanged += (s, e) => Rebuild();
            Get<Button>("Rescan").Click += (s, e) => main.StartScan();
            Get<Button>("Clear").Click += (s, e) => { foreach (var g in groups) g.Checked = false; };
            Get<Button>("Open").Click += (s, e) => OpenFocused();
            Get<Button>("Delete").Click += (s, e) => main.DeleteItems(this, Selected());
            list.SelectionChanged += (s, e) => Totals();
            list.MouseDoubleClick += (s, e) => { if (list.SelectedItem is Item) OpenFocused(); };
            list.PreviewMouseLeftButtonUp += (s, e) =>
            {
                var fe = e.OriginalSource as FrameworkElement;
                var g = fe == null ? null : fe.DataContext as GroupRow;
                if (g != null && !InCheckBox(fe)) Toggle(g);
            };
            list.PreviewKeyDown += (s, e) =>
            {
                var g = list.SelectedItem as GroupRow; var i = list.SelectedItem as Item;
                if (e.Key == Key.Space) { if (g != null) g.Checked = g.Checked == false; else if (i != null) i.Checked = !i.Checked; e.Handled = true; }
                else if (g != null && (e.Key == Key.Enter || (e.Key == Key.Right && !g.Expanded) || (e.Key == Key.Left && g.Expanded))) { Toggle(g); e.Handled = true; }
            };
            Item.CheckedChanged += i => { var g = groups.FirstOrDefault(x => x.Category == i.Category); if (g != null) { g.Refresh(); Totals(); } };
            Rebuild();
        }

        static bool InCheckBox(DependencyObject d)
        {
            for (; d != null; d = VisualTreeHelper.GetParent(d)) { if (d is CheckBox) return true; if (d is ListBoxItem) return false; }
            return false;
        }

        void OpenFocused()
        {
            var i = list.SelectedItem as Item;
            if (i == null) return;
            if (i.Kind == ItemKind.RecycleBin) Process.Start("explorer.exe", "shell:RecycleBinFolder");
            else Process.Start("explorer.exe", "/select,\"" + i.Path + "\"");
        }

        void Toggle(GroupRow g)
        {
            if (!open.Remove(g.Category)) open.Add(g.Category);
            Rebuild();
            list.SelectedItem = groups.FirstOrDefault(x => x.Category == g.Category);
            var c = list.ItemContainerGenerator.ContainerFromItem(list.SelectedItem) as ListBoxItem;
            if (c != null) c.Focus();
        }

        public void Expand(Category c) { open.Add(c); Rebuild(); }

        public void SetItems(List<Item> items) { all = items; scanned = true; lastResult = null; Rebuild(); }

        /// <summary>Drops the rows that are gone. Rows with a problem stay, with the reason shown.</summary>
        public void AfterDelete(HashSet<Item> gone, string message) { all = all.Where(i => !gone.Contains(i)).ToList(); lastResult = message; Rebuild(); }

        IEnumerable<Item> Matching()
        {
            string q = search.Text.Trim();
            var r = all.Where(i => q == "" || i.Path.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
            if (unused)
            {
                DateTime before = DateTime.Now.AddDays(-new[] { 90, 182, 365, 730 }[Math.Max(0, age.SelectedIndex)]);
                long min = new[] { 1L, 10, 50, 100, 500 }[Math.Max(0, minSize.SelectedIndex)] * 1024 * 1024;
                r = r.Where(i => i.LastUsed <= before && i.Size >= min);
            }
            return r;
        }

        /// <summary>Only ticked rows that pass the current search and filters, so a hidden file can never be deleted.</summary>
        public List<Item> Selected() { return groups.SelectMany(g => g.Items).Where(i => i.Checked).ToList(); }
        public int Count { get { return groups.Sum(g => g.Items.Count); } }
        public long Bytes { get { return groups.Sum(g => g.Items.Sum(i => i.Size)); } }
        public IEnumerable<Item> Showing { get { return groups.SelectMany(g => g.Items); } }

        void Rebuild()
        {
            groups = Matching().GroupBy(i => i.Category).Select(g => new GroupRow
            {
                Category = g.Key, Expanded = open.Contains(g.Key), Toggled = Totals,
                Items = (sort.SelectedIndex == 0 ? g.OrderByDescending(i => i.Size) : sort.SelectedIndex == 1 ? g.OrderBy(i => i.LastUsed) : g.OrderBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase)).ToList()
            }).OrderByDescending(g => g.Category.Preselect).ThenByDescending(g => g.Items.Sum(i => i.Size)).ToList();
            var rows = new List<object>();
            foreach (var g in groups) { rows.Add(g); if (g.Expanded) rows.AddRange(g.Items); }
            list.ItemsSource = rows;
            Ui.Show(list, rows.Count > 0);
            Totals();
            main.RefreshHome();
        }

        public void Totals()
        {
            var sel = Selected();
            bool busy = main.Busy;
            Get<TextBlock>("Selection").Text = sel.Count == 0 ? "Nothing selected" : Format.Count(sel.Count, "item", "items") + " selected, " + Format.Size(sel.Sum(i => i.Size));
            Get<Button>("Delete").IsEnabled = sel.Count > 0 && !busy;
            Get<Button>("Clear").IsEnabled = sel.Count > 0 && !busy;
            Get<Button>("Open").IsEnabled = list.SelectedItem is Item;
            Get<Button>("Rescan").IsEnabled = !busy;
            Get<Button>("Rescan").Content = scanned ? "Scan again" : "Scan this PC";
            list.IsEnabled = !busy;
            Ui.Show(Get<UIElement>("Filters"), all.Count > 0);
            Ui.Show(Get<UIElement>("Footer"), all.Count > 0);

            Get<TextBlock>("Summary").Text = lastResult ?? (!scanned ? (unused ? "Large files you have not opened in a long time." : "Files that Windows, browsers and apps leave behind.")
                : unused ? "These are your own files, so nothing is ticked for you. Tick what you no longer need."
                : "Safe categories are already ticked. Open a category to choose individual files and folders.");
            Get<TextBlock>("Empty").Text = groups.Count > 0 ? "" : main.Scanning ? "Scanning\u2026" : !scanned ? "Nothing scanned yet. Choose Scan this PC to begin."
                : all.Count == 0 ? "Nothing found on the scanned drives." : "No files match these filters. Try a shorter period or a smaller size.";
        }

        public void SetNotice(string text) { Get<TextBlock>("NoticeText").Text = text ?? ""; Ui.Show(Get<UIElement>("Notice"), !string.IsNullOrEmpty(text)); }
        public void SetProgress(string text) { lastResult = text; Get<TextBlock>("Summary").Text = text; }
    }

    public class MainView
    {
        public readonly Window Window;
        public readonly ReviewPage Junk, Unused;
        public bool Scanning;
        bool deleting, malware;
        public bool Busy { get { return Scanning || deleting; } }
        readonly Dictionary<string, CheckBox> driveBoxes = new Dictionary<string, CheckBox>();
        readonly bool ready;
        bool scanned;
        ScanEnv env;
        CancellationTokenSource scanCts, malCts;
        List<Threat> threats = new List<Threat>();
        string malSummary = "Not scanned yet";

        T Get<T>(string n) where T : class { return (T)Window.FindName(n); }

        public MainView()
        {
            Window = (Window)Ui.Load("Shell.xaml");
            using (var s = typeof(Ui).Assembly.GetManifestResourceStream("app.ico"))
                if (s != null) Window.Icon = System.Windows.Media.Imaging.BitmapFrame.Create(s, System.Windows.Media.Imaging.BitmapCreateOptions.None, System.Windows.Media.Imaging.BitmapCacheOption.OnLoad);
            foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
                driveBoxes[d.Name] = new CheckBox { IsChecked = true, Content = d.Name.TrimEnd('\\') + (d.VolumeLabel == "" ? "" : "  " + d.VolumeLabel) };

            Junk = new ReviewPage(this, false); Unused = new ReviewPage(this, true);
            Get<Grid>("JunkPage").Children.Add(Junk.Root); Get<Grid>("UnusedPage").Children.Add(Unused.Root);
            foreach (var p in new[] { "Home", "Junk", "Unused", "Malware", "Log" })
            {
                string page = p;
                Get<RadioButton>("Nav" + p).Checked += (s, e) => Go(page);
            }
            Get<Button>("ScanButton").Click += (s, e) => StartScan();
            Get<Button>("ScanCancel").Click += (s, e) => scanCts.Cancel();
            foreach (var c in driveBoxes.Values) c.Click += (s, e) => RefreshHome();

            Get<Button>("MalQuick").Click += (s, e) => StartMalware(QuickPaths(), "Quick scan");
            Get<Button>("MalFull").Click += (s, e) => StartMalware(driveBoxes.Keys.ToList(), "Full scan");
            Get<Button>("MalFolder").Click += (s, e) =>
            {
                using (var d = new System.Windows.Forms.FolderBrowserDialog { Description = "Choose a folder to scan for malware", ShowNewFolderButton = false })
                    if (d.ShowDialog() == System.Windows.Forms.DialogResult.OK) StartMalware(new List<string> { d.SelectedPath }, "Scan of " + d.SelectedPath);
            };
            Get<Button>("MalCancel").Click += (s, e) => malCts.Cancel();
            Get<Button>("MalRemove").Click += (s, e) => RemoveThreats();
            Get<Button>("MalSecurity").Click += (s, e) => Process.Start("windowsdefender://threat/");
            Threat.Changed += RefreshMalware;

            Ui.Show(Get<UIElement>("SupportButton"), Program.SupportUrl.StartsWith("https://", StringComparison.Ordinal));
            Get<Button>("SupportButton").Click += (s, e) => Process.Start(Program.SupportUrl);

            bool admin = ScanEnv.IsAdmin();
            Get<TextBlock>("AdminText").Text = admin ? "Running as administrator. System folders are included." : "Some system folders need administrator rights.";
            Ui.Show(Get<UIElement>("AdminButton"), !admin);
            Get<Button>("AdminButton").Click += (s, e) =>
            {
                try { Process.Start(new ProcessStartInfo(Assembly.GetEntryAssembly().Location) { UseShellExecute = true, Verb = "runas" }); Window.Close(); }
                catch (Win32Exception) { } // The user said no to the Windows prompt.
            };
            Window.Closing += (s, e) =>
            {
                if (deleting) { e.Cancel = true; return; }
                if (scanCts != null) scanCts.Cancel();
                if (malCts != null) malCts.Cancel();
            };
            ready = true;
            RefreshHome(); RefreshMalware();
        }

        public void Go(string page)
        {
            Get<RadioButton>("Nav" + page).IsChecked = true;
            foreach (var p in new[] { "Home", "Junk", "Unused", "Malware", "Log" }) Ui.Show(Get<UIElement>(p + "Page"), p == page);
            if (page != "Log") return;
            string log = Log.Read();
            Get<TextBox>("LogText").Text = log == "" ? "Nothing has been deleted yet." : log;
            Get<TextBox>("LogText").ScrollToEnd();
            Get<TextBlock>("LogNote").Text = "Everything PC Sweep has removed or could not remove. Saved in " + Log.FilePath;
        }

        // ---- Overview ----

        public void RefreshHome()
        {
            if (!ready) return;
            long total = Junk.Bytes + Unused.Bytes;
            Get<TextBlock>("HomeTitle").Text = Scanning ? "Scanning your PC" : !scanned ? "See what is taking up space" : Format.Size(total) + " found to review";
            Get<TextBlock>("HomeText").Text = Scanning ? "You can keep using your PC while this runs." : !scanned ? "PC Sweep looks through your drives for temporary files and files you no longer use. You review the list, and nothing is deleted until you confirm."
                : "Review each list and tick what you want to remove. You will be asked to confirm before anything is deleted.";
            var scan = Get<Button>("ScanButton");
            scan.Content = scanned ? "Scan again" : "Scan this PC";
            scan.IsEnabled = !Busy && driveBoxes.Values.Any(c => c.IsChecked == true);
            Ui.Show(scan, !Scanning); Ui.Show(Get<UIElement>("ScanCancel"), Scanning); Ui.Show(Get<UIElement>("ScanProgress"), Scanning);
            Get<Button>("AdminButton").IsEnabled = !deleting;

            var found = Junk.Showing.Concat(Unused.Showing).ToList();
            var panel = Get<StackPanel>("Drives");
            panel.Children.Clear();
            foreach (var kv in driveBoxes)
            {
                DriveInfo d; long size, free;
                try { d = new DriveInfo(kv.Key); size = d.TotalSize; free = d.TotalFreeSpace; } catch (IOException) { continue; }
                long reclaim = Math.Min(size - free, found.Where(i => i.Path.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase)).Sum(i => i.Size));
                var row = new DockPanel { Margin = new Thickness(0, 9, 0, 0) };
                var old = kv.Value.Parent as Panel; if (old != null) old.Children.Remove(kv.Value);
                kv.Value.IsEnabled = !Busy;
                var top = new DockPanel { LastChildFill = false, Margin = new Thickness(0, 0, 0, 7) };
                top.Children.Add(kv.Value);
                var label = Ui.Text(Format.Size(free) + " free of " + Format.Size(size), 13, "Soft", false);
                DockPanel.SetDock(label, Dock.Right); top.Children.Add(label);
                DockPanel.SetDock(top, Dock.Top); row.Children.Add(top);
                var bar = new Grid { Height = 16 };
                double[] parts = { size - free - reclaim, reclaim, free };
                string[] fills = { "Used", "Reclaim", "Line" };
                for (int i = 0; i < 3; i++)
                {
                    bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0, parts[i]), GridUnitType.Star), MinWidth = i == 1 && reclaim > 0 ? 3 : 0 });
                    var b = new Border { Background = Ui.Brush(fills[i]) }; Grid.SetColumn(b, i); bar.Children.Add(b);
                }
                row.Children.Add(bar);
                panel.Children.Add(row);
            }

            var results = Get<StackPanel>("Results");
            results.Children.Clear();
            AddResult(results, "\uE74D", "Temp and junk", !scanned ? "Not scanned yet" : Format.Count(Junk.Count, "item", "items"), scanned ? Format.Size(Junk.Bytes) : "", "Junk", false);
            AddResult(results, "\uE823", "Unused files", !scanned ? "Not scanned yet" : Format.Count(Unused.Count, "file", "files"), scanned ? Format.Size(Unused.Bytes) : "", "Unused", false);
            AddResult(results, "\uEA18", "Malware", malware ? "Scanning\u2026" : malSummary, "", "Malware", true);
        }

        void AddResult(Panel panel, string glyph, string name, string detail, string size, string page, bool last)
        {
            var row = new DockPanel { Margin = new Thickness(18, 12, 14, 12) };
            var icon = Ui.Text(glyph, 18, "Accent", false); icon.FontFamily = (FontFamily)Application.Current.FindResource("Icons"); icon.Width = 36;
            row.Children.Add(icon);
            var go = new Button { Content = page == "Malware" ? "Open" : "Review", Padding = new Thickness(14, 6, 14, 6), Margin = new Thickness(18, 0, 0, 0) };
            System.Windows.Automation.AutomationProperties.SetName(go, "Review " + name);
            go.Click += (s, e) => Go(page);
            DockPanel.SetDock(go, Dock.Right); row.Children.Add(go);
            var amount = Ui.Text(size, 16, "Ink", true); DockPanel.SetDock(amount, Dock.Right); row.Children.Add(amount);
            var text = new StackPanel(); text.Children.Add(Ui.Text(name, 14, "Ink", true)); text.Children.Add(Ui.Text(detail, 13, "Soft", false));
            row.Children.Add(text);
            panel.Children.Add(new Border { Child = row, BorderBrush = Ui.Brush("Line"), BorderThickness = new Thickness(0, 0, 0, last ? 0 : 1) });
        }

        // ---- Scan and delete ----

        void RefreshAll() { Junk.Totals(); Unused.Totals(); RefreshHome(); }

        public void ShowResults(ScanResult r, ScanEnv e)
        {
            env = e; scanned = true;
            Junk.SetItems(r.Junk); Unused.SetItems(r.Unused);
            Junk.SetNotice(r.NeedAdmin.Count == 0 ? null : "Not checked, because they need administrator rights: " + string.Join(", ", r.NeedAdmin) + ". Use Restart as administrator to include them.");
            Unused.SetNotice("Installed programs, app data, games and cloud-synced folders are left out." + (Scanner.TracksLastOpened() ? "" : " Windows is not recording when files are opened on this PC, so dates may only show when a file was last changed."));
        }

        public async void StartScan()
        {
            if (Busy) return;
            var drives = driveBoxes.Where(k => k.Value.IsChecked == true).Select(k => k.Key).ToList();
            if (drives.Count == 0) { Go("Home"); return; }
            scanCts = new CancellationTokenSource();
            Scanning = true; Go("Home"); RefreshAll();
            var path = Get<TextBlock>("ScanPath"); path.Text = "Starting\u2026";
            IProgress<string> report = new Progress<string>(t => path.Text = t);
            var ct = scanCts.Token;
            ScanResult r = null; ScanEnv e = null; string error = null;
            try
            {
                await Task.Run(() =>
                {
                    e = ScanEnv.Real(drives);
                    r = new Scanner(e, ct, (where, n) => report.Report(n.ToString("N0") + " files checked. " + where)).Run();
                });
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { error = ex.Message; }
            Scanning = false;
            if (r != null) ShowResults(r, e);
            RefreshAll();
            if (error != null) Get<TextBlock>("HomeText").Text = "The scan stopped early: " + error;
        }

        public async void DeleteItems(ReviewPage page, List<Item> items)
        {
            if (Busy || items.Count == 0) return;
            bool bin = items.Any(i => i.Kind == ItemKind.RecycleBin);
            var w = BuildDeleteConfirm(items);
            w.Owner = Window;
            if (w.ShowDialog() != true) return;
            bool toBin = Confirm.UseBin(w);

            deleting = true; RefreshAll();
            IProgress<string> report = new Progress<string>(t => { if (deleting) page.SetProgress(t); });
            var gone = new HashSet<Item>(); var status = new Dictionary<Item, string>();
            long freed = 0; int binned = 0;
            // The shell's recycle call wants a single-threaded apartment.
            var done = new TaskCompletionSource<bool>();
            var worker = new Thread(() =>
            {
                try
                {
                    int n = 0;
                    // Bins go first, so files recycled in this run are not wiped with them.
                    foreach (var i in items.OrderBy(x => x.Kind == ItemKind.RecycleBin ? 0 : 1))
                    {
                        report.Report("Removing " + (++n).ToString("N0") + " of " + items.Count.ToString("N0") + ": " + i.Name);
                        var o = Remover.Remove(i, toBin, env);
                        freed += o.Bytes;
                        if (o.Done) { gone.Add(i); if (toBin && i.Kind != ItemKind.RecycleBin) binned++; } else status[i] = o.Problem;
                        Log.Write((o.Done ? (toBin && i.Kind != ItemKind.RecycleBin ? "Recycled  " : "Deleted   ") : "Kept      ") + i.Path + "  (" + (o.Done ? Format.Size(o.Bytes) : o.Problem) + ")");
                    }
                    done.SetResult(true);
                }
                catch (Exception ex) { done.SetException(ex); }
            });
            worker.SetApartmentState(ApartmentState.STA);
            worker.Start();
            try { await done.Task; }
            finally
            {
                deleting = false;
                foreach (var kv in status) { kv.Key.Status = kv.Value; kv.Key.Checked = false; }
                string msg = freed == 0 && gone.Count == 0 ? "Nothing was removed."
                    : binned > 0 ? "Removed " + Format.Size(freed) + ". " + Format.Count(binned, "item is", "items are") + " in the Recycle Bin; empty it to free the space."
                    : "Freed " + Format.Size(freed) + ".";
                if (status.Count > 0) msg += " " + Format.Count(status.Count, "item was", "items were") + " not fully removed; the reason is shown beside each one.";
                page.AfterDelete(gone, msg);
                RefreshAll();
            }
        }

        public Window BuildDeleteConfirm(List<Item> items)
        {
            string count = Format.Count(items.Count, "item", "items");
            return Confirm.Build("Delete " + count + " (" + Format.Size(items.Sum(i => i.Size)) + ")?",
                string.Join(", ", items.GroupBy(i => i.Category).Select(g => g.Key.Name + " (" + g.Count().ToString("N0") + ")")) + ". Check the full list below before you continue.",
                items.Select(i => i.Kind == ItemKind.RecycleBin ? i.Name : i.Kind == ItemKind.FolderContents ? i.Path + "\\ (contents)" : i.Path),
                "Delete " + count, items.Any(i => i.Kind != ItemKind.RecycleBin), items.Any(i => !i.Category.Preselect), items.Any(i => i.Kind == ItemKind.RecycleBin));
        }

        // ---- Malware ----

        static List<string> QuickPaths()
        {
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return new[] {
                Path.Combine(profile, "Downloads"),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp") }.Where(Directory.Exists).ToList();
        }

        public void ShowThreats(DefenderScan r, string what)
        {
            threats = r.Threats;
            string n = Format.Count(threats.Count, "threat", "threats");
            malSummary = r.Error != null ? (threats.Count > 0 ? n + " found, scan incomplete" : "Last scan did not finish") : threats.Count > 0 ? n + " found" : "No threats found, " + DateTime.Now.ToString("d MMM, HH:mm");
            Get<TextBlock>("MalResult").Text = threats.Count > 0 ? n + " found" : r.Error != null ? "The scan did not finish" : "No threats found";
            Get<TextBlock>("MalDetail").Text = r.Error ?? (threats.Count > 0 ? "Untick anything you want to keep. Removed files go to Defender's quarantine, where Windows Security can restore them." : what + " finished at " + DateTime.Now.ToString("HH:mm") + ".");
            RefreshMalware();
        }

        void RefreshMalware()
        {
            foreach (var b in new[] { "MalQuick", "MalFull", "MalFolder" }) Get<Button>(b).IsEnabled = !malware;
            Ui.Show(Get<UIElement>("MalCancel"), malware && malCts != null); Ui.Show(Get<UIElement>("MalProgress"), malware);
            var list = Get<ListBox>("MalList");
            if (list.ItemsSource != threats) list.ItemsSource = threats;
            Ui.Show(list, threats.Count > 0); Ui.Show(Get<UIElement>("MalRemove"), threats.Count > 0);
            list.IsEnabled = !malware;
            Get<Button>("MalRemove").IsEnabled = !malware && threats.Any(t => t.Checked && t.Status != "Removed");
            RefreshHome();
        }

        async void StartMalware(List<string> paths, string what)
        {
            malCts = new CancellationTokenSource(); malware = true;
            threats = new List<Threat>();
            Get<TextBlock>("MalResult").Text = ""; Get<TextBlock>("MalDetail").Text = "";
            RefreshMalware();
            var started = DateTime.Now; string current = "";
            var timer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            timer.Tick += (s, e) => Get<TextBlock>("MalPath").Text = (DateTime.Now - started).ToString(@"h\:mm\:ss") + "  Defender is scanning " + current;
            timer.Start();
            Get<TextBlock>("MalPath").Text = "Starting Defender\u2026";
            var ct = malCts.Token; DefenderScan r = null;
            try { r = await Task.Run(() => Defender.Scan(paths, ct, p => current = p)); }
            catch (OperationCanceledException) { r = new DefenderScan { Error = "You cancelled the scan, so some files were not checked." }; }
            catch (Exception ex) { r = new DefenderScan { Error = ex.Message }; }
            timer.Stop(); malware = false; malCts = null;
            Log.Write(what + " for malware: " + (r.Error ?? Format.Count(r.Threats.Count, "threat", "threats") + " found"));
            ShowThreats(r, what);
        }

        async void RemoveThreats()
        {
            var chosen = threats.Where(t => t.Checked && t.Status != "Removed").ToList();
            string n = Format.Count(chosen.Count, "threat", "threats");
            var w = Confirm.Build("Remove " + n + "?", "Defender will quarantine these files so they can no longer run. Windows may ask for administrator rights.", chosen.Select(t => t.Name + "  \u2013  " + t.Path), "Remove " + n, false, false, false);
            w.Owner = Window;
            if (w.ShowDialog() != true) return;
            malware = true; RefreshMalware();
            Get<TextBlock>("MalPath").Text = "Removing " + n + "\u2026";
            string error = null;
            var status = new Dictionary<Threat, string>();
            try
            {
                await Task.Run(() =>
                {
                    Defender.Quarantine(chosen.Select(t => t.Path).ToList());
                    foreach (var t in chosen)
                    {
                        // Look again rather than assume it worked.
                        bool clean = !File.Exists(t.Path);
                        if (!clean) { var again = Defender.Scan(new[] { t.Path }, CancellationToken.None, null); clean = again.Error == null && again.Threats.Count == 0; }
                        status[t] = clean ? "Removed" : "Still there. Use Windows Security";
                    }
                });
            }
            catch (Win32Exception) { error = "Administrator rights were not given, so nothing was removed."; }
            catch (Exception ex) { error = ex.Message; }
            malware = false;
            foreach (var kv in status) { kv.Key.Status = kv.Value; Log.Write("Malware: " + kv.Key.Name + "  " + kv.Key.Path + "  (" + kv.Value + ")"); }
            int left = threats.Count(t => t.Status != "Removed");
            malSummary = left == 0 ? "All threats removed" : Format.Count(left, "threat", "threats") + " not removed";
            Get<TextBlock>("MalResult").Text = malSummary;
            if (error != null) Get<TextBlock>("MalDetail").Text = error;
            RefreshMalware();
        }
    }
}
