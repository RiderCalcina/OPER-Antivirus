using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Security.Cryptography;

using OpenPER.Core.Storage;
namespace OpenPER.Core.ClamAV
{
    public sealed class IocIndicator
    {
        public string Type = string.Empty;
        public string Value = string.Empty;
        public string Source = string.Empty;
    }

    public sealed class IocMatch
    {
        public string Type = string.Empty;
        public string Indicator = string.Empty;
        public string Location = string.Empty;
        public string Source = string.Empty;
    }

    public sealed class IocProgress
    {
        public string Stage = string.Empty;
        public int Percent;
        public bool Indeterminate;
        public long Current;
        public long Total;
        public string CurrentItem = string.Empty;
    }

    public static class IocStore
    {
        private static readonly Regex PatternRegex =
            new Regex("\"pattern\"\\s*:\\s*\"([^\"]+)\"", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        private static readonly Regex ConditionRegex =
            new Regex("\\[\\s*([^\\]]+?)\\s*\\]", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        private static readonly Regex CompareRegex =
            new Regex("^\\s*([^:]+):(.+?)\\s*=\\s*'([^']*)'\\s*$", RegexOptions.Compiled, TimeSpan.FromSeconds(2));

        public static string IocDir
        {
            get { return Path.Combine(AppPaths.DataDir, "iocs"); }
        }

        public static void EnsureLayout()
        {
            try { AppPaths.EnsureLayout(); } catch { }
            try { if (!Directory.Exists(IocDir)) Directory.CreateDirectory(IocDir); } catch { }
        }

        public static int LocalIndicatorCount()
        {
            int n = 0;
            try
            {
                List<IocIndicator> list = LoadAll();
                n = list.Count;
            }
            catch { }
            return n;
        }

        public static List<IocIndicator> LoadAll()
        {
            List<IocIndicator> result = new List<IocIndicator>();
            EnsureLayout();
            try
            {
                string[] files = Directory.GetFiles(IocDir, "*.stix2");
                for (int i = 0; i < files.Length; i++)
                {
                    try
                    {
                        string json = File.ReadAllText(files[i], Encoding.UTF8);
                        string source = Path.GetFileName(files[i]);
                        List<IocIndicator> parsed = ParseStix2(json, source);
                        result.AddRange(parsed);
                    }
                    catch { }
                }
                string[] jsonFiles = Directory.GetFiles(IocDir, "*.json");
                for (int i = 0; i < jsonFiles.Length; i++)
                {
                    try
                    {
                        string json = File.ReadAllText(jsonFiles[i], Encoding.UTF8);
                        string source = Path.GetFileName(jsonFiles[i]);
                        List<IocIndicator> parsed = ParseStix2(json, source);
                        result.AddRange(parsed);
                    }
                    catch { }
                }
            }
            catch { }
            return result;
        }

        public static List<IocIndicator> ParseStix2(string json, string source)
        {
            List<IocIndicator> result = new List<IocIndicator>();
            if (string.IsNullOrEmpty(json)) return result;

            MatchCollection matches = PatternRegex.Matches(json);
            for (int i = 0; i < matches.Count; i++)
            {
                string pattern = matches[i].Groups[1].Value;
                MatchCollection conds = ConditionRegex.Matches(pattern);
                for (int j = 0; j < conds.Count; j++)
                {
                    string cond = conds[j].Groups[1].Value.Trim();
                    Match m = CompareRegex.Match(cond);
                    if (!m.Success) continue;

                    string left = m.Groups[1].Value.Trim().ToLowerInvariant();
                    string mid = m.Groups[2].Value.Trim().ToLowerInvariant();
                    string value = m.Groups[3].Value;

                    string type = left + ":" + mid;
                    if (type.IndexOf("hashes") >= 0)
                    {
                        type = left + ":hashes." + mid.Replace("'", "").Replace("\"", "").Trim();
                    }

                    if (string.IsNullOrEmpty(value)) continue;
                    IocIndicator ind = new IocIndicator();
                    ind.Type = type;
                    ind.Value = value;
                    ind.Source = source ?? string.Empty;
                    result.Add(ind);
                }
            }
            return result;
        }

        private static HttpClient CreateIocHttpClient()
        {
            SocketsHttpHandler handler = new SocketsHttpHandler();
            handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
            handler.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            HttpClient client = new HttpClient(handler, disposeHandler: true);
            client.Timeout = TimeSpan.FromSeconds(45);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("OpenPER/" + AppPaths.ProductVersion);
            return client;
        }

        private static bool IsSafeFeedSegment(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return false;
            if (value.Contains("..") || value.Contains("://") || value.IndexOfAny(new char[] { '?', '#' }) >= 0)
                return false;
            return true;
        }

        public static List<string> ResolveDownloadUrls()
        {
            List<string> urls = new List<string>();
            try
            {
                using (HttpClient client = CreateIocHttpClient())
                {
                    string yaml = client.GetStringAsync("https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml")
                        .GetAwaiter().GetResult();
                    Regex blockRegex = new Regex("github:\\s*\\n\\s*owner:\\s*(\\S+)\\s*\\n\\s*repo:\\s*(\\S+)\\s*\\n\\s*branch:\\s*(\\S+)\\s*\\n\\s*path:\\s*(\\S+)",
                        RegexOptions.Compiled, TimeSpan.FromSeconds(2));
                    MatchCollection mc = blockRegex.Matches(yaml);
                    for (int i = 0; i < mc.Count; i++)
                    {
                        string owner = mc[i].Groups[1].Value.Trim();
                        string repo = mc[i].Groups[2].Value.Trim();
                        string branch = mc[i].Groups[3].Value.Trim();
                        string path = mc[i].Groups[4].Value.Trim().TrimStart('/');
                        if (!IsSafeFeedSegment(owner) || !IsSafeFeedSegment(repo) ||
                            !IsSafeFeedSegment(branch) || !IsSafeFeedSegment(path))
                            continue;
                        string url = "https://raw.githubusercontent.com/" + owner + "/" + repo + "/" + branch + "/" + path;
                        if (!urls.Contains(url)) urls.Add(url);
                    }
                }
            }
            catch { }

            string[] extra = new string[]
            {
                "https://raw.githubusercontent.com/Te-k/stalkerware-indicators/master/generated/stalkerware.stix2"
            };
            for (int i = 0; i < extra.Length; i++)
                if (!urls.Contains(extra[i])) urls.Add(extra[i]);

            return urls;
        }

        private static string SafeFeedFileName(string url, int index)
        {
            Uri uri = new Uri(url);
            string baseName = Path.GetFileName(uri.AbsolutePath);
            if (string.IsNullOrEmpty(baseName)) baseName = "ioc_" + index + ".stix2";
            if (!baseName.EndsWith(".stix2", StringComparison.OrdinalIgnoreCase) &&
                !baseName.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                baseName += ".stix2";
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(url));
                return string.Format("{0:x2}{1:x2}{2:x2}{3:x2}_{4}", hash[0], hash[1], hash[2], hash[3], baseName);
            }
        }

        public static int DownloadAll(IProgress<IocProgress> progress, CancellationToken token, Action<LogLevel, string> log)
        {
            EnsureLayout();
            List<string> urls = ResolveDownloadUrls();
            int downloaded = 0;
            int total = urls.Count;
            using (HttpClient client = CreateIocHttpClient())
            {
                for (int i = 0; i < urls.Count; i++)
                {
                    if (token.IsCancellationRequested) break;
                    Report(progress, "Descargando IOCs (" + (i + 1) + "/" + total + ")...", (int)((double)i / Math.Max(1, total) * 100), true);
                    try
                    {
                        Uri uri;
                        if (!Uri.TryCreate(urls[i], UriKind.Absolute, out uri) ||
                            uri.Scheme != Uri.UriSchemeHttps ||
                            !string.Equals(uri.Host, "raw.githubusercontent.com", StringComparison.OrdinalIgnoreCase))
                            continue;

                        string fileName = SafeFeedFileName(urls[i], i);
                        string dest = Path.Combine(IocDir, fileName);
                        string tmp = dest + ".part";
                        using (HttpResponseMessage resp = client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token).GetAwaiter().GetResult())
                        {
                            resp.EnsureSuccessStatusCode();
                            using (Stream s = resp.Content.ReadAsStreamAsync(token).GetAwaiter().GetResult())
                            using (FileStream fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                                s.CopyTo(fs);
                        }
                        if (File.Exists(dest)) File.Delete(dest);
                        File.Move(tmp, dest);
                        downloaded++;
                        Emit(log, LogLevel.Ok, "IOC descargado: " + fileName);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (Exception ex)
                    {
                        Emit(log, LogLevel.Warn, "No se pudo descargar " + urls[i] + ": " + ex.Message);
                    }
                }
            }
            Report(progress, "Descarga de IOCs completada.", 100, false);
            return downloaded;
        }

        public static List<IocMatch> Search(
            IProgress<IocProgress> progress,
            CancellationToken token,
            Action<LogLevel, string> log,
            IEnumerable<string> scanPaths)
        {
            List<IocMatch> matches = new List<IocMatch>();
            List<IocIndicator> indicators = LoadAll();
            if (indicators.Count == 0)
            {
                Emit(log, LogLevel.Warn, "No hay IOCs descargados. Actualiza primero la base.");
                return matches;
            }

            Dictionary<string, HashSet<string>> exactByType = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, List<string>> listByType = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> sourceLookup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < indicators.Count; i++)
            {
                IocIndicator ind = indicators[i];
                string key = ind.Type.ToLowerInvariant();
                HashSet<string> set;
                if (!exactByType.TryGetValue(key, out set))
                {
                    set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    exactByType[key] = set;
                    listByType[key] = new List<string>();
                }
                if (set.Add(ind.Value))
                {
                    listByType[key].Add(ind.Value);
                    sourceLookup[key + "\u0001" + ind.Value] = ind.Source;
                }
            }

            bool needSha256 = exactByType.ContainsKey("file:hashes.sha256");
            bool needMd5 = exactByType.ContainsKey("file:hashes.md5");
            bool needSha1 = exactByType.ContainsKey("file:hashes.sha1");
            Stopwatch reportWatch = Stopwatch.StartNew();
            long lastReportMs = -1000;
            Action<string, int, string> reportThrottled = delegate(string stage, int pct, string item)
            {
                long nowMs = reportWatch.ElapsedMilliseconds;
                if (nowMs - lastReportMs >= 200)
                {
                    lastReportMs = nowMs;
                    Report(progress, stage, pct, true, item);
                }
            };

            int step = 0;

            step++;
            Report(progress, "Analizando procesos en ejecucion...", step * 25, true);
            try
            {
                Process[] procs = Process.GetProcesses();
                for (int i = 0; i < procs.Length; i++)
                {
                    if (token.IsCancellationRequested) break;
                    Process p = procs[i];
                    try
                    {
                        string name = p.ProcessName;
                        reportThrottled("Analizando procesos en ejecucion...", 25, name + " (PID " + p.Id + ")");
                        CheckIndicator(matches, exactByType, listByType, sourceLookup, "process:name", name, "Proceso: " + name + " (PID " + p.Id + ")");
                        try
                        {
                            string path = p.MainModule.FileName;
                            CheckIndicator(matches, exactByType, listByType, sourceLookup, "file:path", path, "Proceso: " + name + " -> " + path);
                            if (needSha256 && File.Exists(path))
                            {
                                string s256, m5, s1;
                                ComputeHashesSinglePass(path, true, false, false, out s256, out m5, out s1);
                                if (!string.IsNullOrEmpty(s256))
                                    CheckIndicator(matches, exactByType, listByType, sourceLookup, "file:hashes.sha256", s256, "Proceso: " + name + " -> " + path);
                            }
                        }
                        catch { }
                    }
                    catch { }
                    finally { try { p.Dispose(); } catch { } }
                }
            }
            catch (Exception ex) { Emit(log, LogLevel.Warn, "Error analizando procesos: " + ex.Message); }

            step++;
            Report(progress, "Analizando archivos...", step * 25, true);
            List<string> paths = new List<string>();
            if (scanPaths != null)
            {
                foreach (string p in scanPaths)
                    if (!string.IsNullOrEmpty(p)) paths.Add(p);
            }
            if (paths.Count == 0)
            {
                paths.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
                paths.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
                paths.Add(Path.GetTempPath());
                string startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
                if (!string.IsNullOrEmpty(startup)) paths.Add(startup);
            }

            foreach (string root in paths)
            {
                if (token.IsCancellationRequested) break;
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                try
                {
                    foreach (string file in SafeEnumerateFiles(root, token))
                    {
                        if (token.IsCancellationRequested) break;
                        try
                        {
                            reportThrottled("Analizando archivos...", 50, file);
                            string name = Path.GetFileName(file);
                            CheckIndicator(matches, exactByType, listByType, sourceLookup, "file:name", name, file);
                            CheckIndicator(matches, exactByType, listByType, sourceLookup, "file:path", file, file);

                            if (needSha256 || needMd5 || needSha1)
                            {
                                try
                                {
                                    FileInfo fi = new FileInfo(file);
                                    if (fi.Length <= 25 * 1024 * 1024)
                                    {
                                        string sha256, md5, sha1;
                                        ComputeHashesSinglePass(file, needSha256, needMd5, needSha1, out sha256, out md5, out sha1);
                                        if (needSha256 && !string.IsNullOrEmpty(sha256))
                                            CheckIndicator(matches, exactByType, listByType, sourceLookup, "file:hashes.sha256", sha256, file);
                                        if (needMd5 && !string.IsNullOrEmpty(md5))
                                            CheckIndicator(matches, exactByType, listByType, sourceLookup, "file:hashes.md5", md5, file);
                                        if (needSha1 && !string.IsNullOrEmpty(sha1))
                                            CheckIndicator(matches, exactByType, listByType, sourceLookup, "file:hashes.sha1", sha1, file);
                                    }
                                }
                                catch { }
                            }
                        }
                        catch { }
                    }
                }
                catch (Exception ex) { Emit(log, LogLevel.Warn, "Error analizando " + root + ": " + ex.Message); }
            }

            step++;
            Report(progress, "Analizando dominios y DNS...", step * 25, true);
            try
            {
                string hosts = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
                if (File.Exists(hosts))
                {
                    string content = File.ReadAllText(hosts);
                    CheckNetworkIndicators(matches, listByType, sourceLookup, content, hosts);
                }
            }
            catch { }

            try
            {
                ProcessResult r = Proc.Run("ipconfig.exe", "/displaydns", null, 30000, token);
                if (!string.IsNullOrEmpty(r.Output))
                {
                    CheckNetworkIndicators(matches, listByType, sourceLookup, r.Output, "Cache DNS");
                }
            }
            catch { }

            step++;
            Report(progress, "Analizando el registro de Windows...", step * 25, true);
            try
            {
                string[] regPaths = new string[]
                {
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
                };
                for (int r = 0; r < regPaths.Length; r++)
                {
                    try
                    {
                        using (Microsoft.Win32.RegistryKey key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(regPaths[r]))
                        {
                            if (key == null) continue;
                            string[] names = key.GetValueNames();
                            for (int n = 0; n < names.Length; n++)
                            {
                                string val = key.GetValue(names[n]) as string;
                                if (string.IsNullOrEmpty(val)) continue;
                                foreach (KeyValuePair<string, List<string>> kv in listByType)
                                {
                                    for (int i = 0; i < kv.Value.Count; i++)
                                    {
                                        string ind = kv.Value[i];
                                        if (ind.Length < 4) continue;
                                        if (val.IndexOf(ind, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                            names[n].IndexOf(ind, StringComparison.OrdinalIgnoreCase) >= 0)
                                        {
                                            IocMatch m = new IocMatch();
                                            m.Type = kv.Key;
                                            m.Indicator = ind;
                                            m.Location = "Registro: " + regPaths[r] + " -> " + names[n];
                                            m.Source = LookupSource(sourceLookup, kv.Key, ind);
                                            matches.Add(m);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }

            Report(progress, "Busqueda de IOCs completada.", 100, false);
            Emit(log, LogLevel.Info, "Busqueda de IOCs finalizada: " + matches.Count + " coincidencia(s).");
            return matches;
        }

        private static void CheckNetworkIndicators(
            List<IocMatch> matches,
            Dictionary<string, List<string>> listByType,
            Dictionary<string, string> sourceLookup,
            string content,
            string location)
        {
            string[] netKeys = new string[] { "domain-name:value", "url:value" };
            for (int k = 0; k < netKeys.Length; k++)
            {
                List<string> list;
                if (!listByType.TryGetValue(netKeys[k], out list)) continue;
                for (int i = 0; i < list.Count; i++)
                {
                    string ind = list[i];
                    if (ind.Length < 4) continue;
                    if (content.IndexOf(ind, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        IocMatch m = new IocMatch();
                        m.Type = netKeys[k];
                        m.Indicator = ind;
                        m.Location = location;
                        m.Source = LookupSource(sourceLookup, netKeys[k], ind);
                        matches.Add(m);
                    }
                }
            }
        }

        private static void CheckIndicator(
            List<IocMatch> matches,
            Dictionary<string, HashSet<string>> exactByType,
            Dictionary<string, List<string>> listByType,
            Dictionary<string, string> sourceLookup,
            string type,
            string value,
            string location)
        {
            if (string.IsNullOrEmpty(value)) return;
            HashSet<string> exact;
            if (!exactByType.TryGetValue(type, out exact)) return;

            if (type.IndexOf("hashes", StringComparison.OrdinalIgnoreCase) >= 0 ||
                string.Equals(type, "file:name", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(type, "process:name", StringComparison.OrdinalIgnoreCase))
            {
                if (exact.Contains(value))
                {
                    matches.Add(new IocMatch
                    {
                        Type = type,
                        Indicator = value,
                        Location = location,
                        Source = LookupSource(sourceLookup, type, value)
                    });
                }
                return;
            }

            List<string> list = listByType[type];
            for (int i = 0; i < list.Count; i++)
            {
                string ind = list[i];
                if (ind.Length < 4) continue;
                if (value.IndexOf(ind, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    matches.Add(new IocMatch
                    {
                        Type = type,
                        Indicator = ind,
                        Location = location,
                        Source = LookupSource(sourceLookup, type, ind)
                    });
                }
            }
        }

        private static string LookupSource(Dictionary<string, string> sourceLookup, string type, string value)
        {
            string source;
            return sourceLookup.TryGetValue(type.ToLowerInvariant() + "\u0001" + value, out source)
                ? source
                : string.Empty;
        }

        private static IEnumerable<string> SafeEnumerateFiles(string root, CancellationToken token)
        {
            Stack<string> dirs = new Stack<string>();
            dirs.Push(root);
            while (dirs.Count > 0)
            {
                if (token.IsCancellationRequested) yield break;
                string current = dirs.Pop();

                IEnumerator<FileSystemInfo> it = null;
                try
                {
                    it = new DirectoryInfo(current).EnumerateFileSystemInfos().GetEnumerator();
                }
                catch
                {
                    continue;
                }

                using (it)
                {
                    while (true)
                    {
                        if (token.IsCancellationRequested) yield break;
                        FileSystemInfo entry;
                        try
                        {
                            if (!it.MoveNext()) break;
                            entry = it.Current;
                        }
                        catch
                        {
                            break;
                        }

                        if (entry is FileInfo)
                        {
                            yield return entry.FullName;
                        }
                        else if (entry is DirectoryInfo sub)
                        {
                            try
                            {
                                if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)
                                    dirs.Push(sub.FullName);
                            }
                            catch { }
                        }
                    }
                }
            }
        }

        private static void ComputeHashesSinglePass(
            string path,
            bool needSha256,
            bool needMd5,
            bool needSha1,
            out string sha256Hex,
            out string md5Hex,
            out string sha1Hex)
        {
            sha256Hex = null;
            md5Hex = null;
            sha1Hex = null;
            if (!needSha256 && !needMd5 && !needSha1) return;

            IncrementalHash inc256 = needSha256 ? IncrementalHash.CreateHash(HashAlgorithmName.SHA256) : null;
            IncrementalHash incMd5 = needMd5 ? IncrementalHash.CreateHash(HashAlgorithmName.MD5) : null;
            IncrementalHash incSha1 = needSha1 ? IncrementalHash.CreateHash(HashAlgorithmName.SHA1) : null;
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        if (inc256 != null) inc256.AppendData(buffer, 0, read);
                        if (incMd5 != null) incMd5.AppendData(buffer, 0, read);
                        if (incSha1 != null) incSha1.AppendData(buffer, 0, read);
                    }
                }
                if (inc256 != null) sha256Hex = ToHex(inc256.GetHashAndReset());
                if (incMd5 != null) md5Hex = ToHex(incMd5.GetHashAndReset());
                if (incSha1 != null) sha1Hex = ToHex(incSha1.GetHashAndReset());
            }
            catch
            {
            }
            finally
            {
                if (inc256 != null) inc256.Dispose();
                if (incMd5 != null) incMd5.Dispose();
                if (incSha1 != null) incSha1.Dispose();
            }
        }

        private static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }

        private static void Report(IProgress<IocProgress> progress, string stage, int percent, bool indeterminate)
        {
            Report(progress, stage, percent, indeterminate, string.Empty);
        }

        private static void Report(IProgress<IocProgress> progress, string stage, int percent, bool indeterminate, string currentItem)
        {
            if (progress == null) return;
            IocProgress p = new IocProgress();
            p.Stage = stage;
            p.Percent = percent;
            p.Indeterminate = indeterminate;
            p.CurrentItem = currentItem ?? string.Empty;
            try { progress.Report(p); } catch { }
        }

        private static void Emit(Action<LogLevel, string> log, LogLevel level, string message)
        {
            try
            {
                if (log != null) log(level, message);
                else AppLog.Write(level, message);
            }
            catch { }
        }
    }
}
