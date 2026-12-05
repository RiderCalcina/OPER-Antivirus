using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using OpenPER.Core.Storage;

namespace OpenPER.Core.ClamAV
{
    public sealed class UsbCleanReport
    {
        public int DrivesProcessed;
        public int ShortcutsQuarantined;
        public int AutorunsQuarantined;
        public int FilesUnhidden;
        public int FoldersUnhidden;
        public readonly List<ScanThreat> Threats = new List<ScanThreat>();

        public int TotalUnhidden { get { return FilesUnhidden + FoldersUnhidden; } }
        public int TotalUsbThreats { get { return ShortcutsQuarantined + AutorunsQuarantined; } }

        public string BuildUserSummary()
        {
            List<string> parts = new List<string>();
            if (TotalUsbThreats > 0)
                parts.Add(string.Format("{0} acceso(s) falso(s) bloqueado(s)", TotalUsbThreats));
            if (TotalUnhidden > 0)
                parts.Add(string.Format("{0} archivo(s)/carpeta(s) recuperado(s)", TotalUnhidden));
            return parts.Count == 0 ? "Sin elementos ocultos ni accesos falsos en USB." : string.Join(", ", parts) + ".";
        }
    }

    /// <summary>
    /// Protección preventiva y recuperación para memorias USB:
    /// detecta accesos directos (.lnk) y autorun.inf maliciosos y restaura archivos/carpetas
    /// ocultos por gusanos USB sin tocar carpetas protegidas del sistema.
    /// </summary>
    public static class UsbShield
    {
        private const long MaxInspectBytes = 512L * 1024;

        private static readonly HashSet<string> ProtectedSystemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "System Volume Information",
            "$RECYCLE.BIN",
            "RECYCLER",
            "Recycled",
            ".Trashes",
            ".Spotlight-V100",
            ".fseventsd",
            "pagefile.sys",
            "hiberfil.sys",
            "IndexerVolumeGuid",
            "WPSettings.dat",
            "desktop.ini",
            "thumbs.db"
        };

        private static readonly string[] ScriptLaunchers = new string[]
        {
            "cmd.exe", "wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe",
            "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "forfiles.exe"
        };

        private static readonly string[] DangerousPayloadMarkers = new string[]
        {
            "/c ", "/k ", "-enc", "-encodedcommand", "hidden", "windowstyle",
            ".vbs", ".vbe", ".jse", ".js ", ".wsf", ".bat", ".cmd", ".hta",
            "http://", "https://", "rundll32", "wscript", "cscript", "mshta", "powershell"
        };

        private static readonly string[] AutorunExecMarkers = new string[]
        {
            ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".scr", ".pif", ".com",
            "cmd", "wscript", "cscript", "powershell", "mshta", "rundll32"
        };

        public static bool IsRemovableDriveRoot(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string root = Path.GetPathRoot(Path.GetFullPath(path));
                if (string.IsNullOrEmpty(root)) return false;
                DriveInfo di = new DriveInfo(root);
                return di.IsReady && di.DriveType == DriveType.Removable;
            }
            catch
            {
                return false;
            }
        }

        public static UsbCleanReport ProcessRemovableTargets(
            IList<string> targets,
            bool cleanShortcuts,
            bool unhideFiles,
            CancellationToken token,
            Action<LogLevel, string> log)
        {
            UsbCleanReport report = new UsbCleanReport();
            if (targets == null || (!cleanShortcuts && !unhideFiles)) return report;

            HashSet<string> processedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < targets.Count; i++)
            {
                if (token.IsCancellationRequested) break;
                string raw = targets[i];
                if (string.IsNullOrWhiteSpace(raw)) continue;

                try
                {
                    string full = Path.GetFullPath(raw.Trim().Trim('"'));
                    if (!Directory.Exists(full)) continue;

                    string root = Path.GetPathRoot(full);
                    if (string.IsNullOrEmpty(root)) continue;

                    DriveInfo drive = new DriveInfo(root);
                    if (!drive.IsReady || drive.DriveType != DriveType.Removable) continue;

                    if (!processedRoots.Add(full)) continue;
                    report.DrivesProcessed++;

                    HashSet<string> quarantinedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    if (cleanShortcuts)
                        InspectAndCleanShortcutsAndAutorun(full, root, token, report, quarantinedPaths, log);

                    if (unhideFiles && !token.IsCancellationRequested)
                        UnhideSafeTree(full, token, report, quarantinedPaths, log);
                }
                catch (Exception ex)
                {
                    if (log != null) log(LogLevel.Warn, "Escudo USB: " + ex.Message);
                }
            }

            return report;
        }

        private static void InspectAndCleanShortcutsAndAutorun(
            string basePath,
            string driveRoot,
            CancellationToken token,
            UsbCleanReport report,
            HashSet<string> quarantinedPaths,
            Action<LogLevel, string> log)
        {
            // 1. Revisar autorun.inf en la raíz de la memoria USB
            try
            {
                string autorunPath = Path.Combine(driveRoot, "autorun.inf");
                if (File.Exists(autorunPath) && IsSuspiciousAutorun(autorunPath))
                {
                    QuarantineUsbThreat(autorunPath, "USB.Autorun.Inf", true, report, quarantinedPaths, log);
                }
            }
            catch
            {
            }

            // 2. Revisar accesos directos (.lnk) en la raíz y carpetas visibles/ocultas (sin seguir enlaces simbólicos)
            Stack<string> dirs = new Stack<string>();
            dirs.Push(basePath);

            while (dirs.Count > 0)
            {
                if (token.IsCancellationRequested) break;
                string current = dirs.Pop();

                FileInfo[] files;
                DirectoryInfo[] subdirs;
                try
                {
                    DirectoryInfo di = new DirectoryInfo(current);
                    files = di.GetFiles("*.lnk");
                    subdirs = di.GetDirectories();
                }
                catch
                {
                    continue;
                }

                for (int i = 0; i < files.Length; i++)
                {
                    if (token.IsCancellationRequested) break;
                    FileInfo lnk = files[i];
                    try
                    {
                        if (IsSuspiciousShortcut(lnk, current, log))
                        {
                            QuarantineUsbThreat(lnk.FullName, "USB.Shortcut.Malicioso", false, report, quarantinedPaths, log);
                        }
                    }
                    catch
                    {
                    }
                }

                for (int i = 0; i < subdirs.Length; i++)
                {
                    DirectoryInfo sub = subdirs[i];
                    try
                    {
                        if (IsProtectedSystemDirectory(sub.Name)) continue;
                        if ((sub.Attributes & FileAttributes.ReparsePoint) == FileAttributes.ReparsePoint) continue;
                        dirs.Push(sub.FullName);
                    }
                    catch
                    {
                    }
                }
            }
        }

        private static void QuarantineUsbThreat(
            string path,
            string signature,
            bool isAutorun,
            UsbCleanReport report,
            HashSet<string> quarantinedPaths,
            Action<LogLevel, string> log)
        {
            QuarantineResult qr = QuarantineStore.QuarantineFile(path, signature);
            if (qr.Success)
            {
                quarantinedPaths.Add(path);
                if (isAutorun) report.AutorunsQuarantined++;
                else report.ShortcutsQuarantined++;
                report.Threats.Add(new ScanThreat { Path = path, Signature = signature });
                if (log != null) log(LogLevel.Threat, "[USB Escudo] Aislado en cuarentena (" + signature + "): " + path);
            }
            else if (log != null)
            {
                log(LogLevel.Warn, "No se pudo aislar '" + path + "': " + qr.Error);
            }
        }

        private static bool IsSuspiciousAutorun(string path)
        {
            FileInfo info = new FileInfo(path);
            if (!info.Exists || info.Length <= 0 || info.Length > MaxInspectBytes) return false;

            string text = File.ReadAllText(path, Encoding.UTF8);
            string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.Length == 0 || line.StartsWith(";")) continue;
                string lower = line.ToLowerInvariant();
                if (lower.StartsWith("open=") || lower.StartsWith("shellexecute=") ||
                    (lower.Contains("shell\\") && lower.Contains("command=")))
                {
                    for (int m = 0; m < AutorunExecMarkers.Length; m++)
                    {
                        if (lower.Contains(AutorunExecMarkers[m])) return true;
                    }
                }
            }
            return false;
        }

        private static bool IsSuspiciousShortcut(FileInfo lnk, string parentDir, Action<LogLevel, string> log)
        {
            if (!lnk.Exists || lnk.Length <= 0 || lnk.Length > MaxInspectBytes) return false;

            byte[] data = File.ReadAllBytes(lnk.FullName);
            // Verificar firma básica de Windows Shell Link ('L\0\0\0')
            if (data.Length < 4 || data[0] != 0x4C || data[1] != 0x00 || data[2] != 0x00 || data[3] != 0x00)
                return false;

            string stringsLower = ExtractSearchableStrings(data).ToLowerInvariant();

            bool hasLauncher = false;
            for (int i = 0; i < ScriptLaunchers.Length; i++)
            {
                if (stringsLower.Contains(ScriptLaunchers[i]))
                {
                    hasLauncher = true;
                    break;
                }
            }

            bool hasPayloadMarker = false;
            for (int i = 0; i < DangerousPayloadMarkers.Length; i++)
            {
                if (stringsLower.Contains(DangerousPayloadMarkers[i]))
                {
                    hasPayloadMarker = true;
                    break;
                }
            }

            if (hasLauncher && hasPayloadMarker)
                return true;

            // Patrón clásico de gusano USB: "<Nombre>.lnk" junto a "<Nombre>" oculto (Hidden|System)
            string baseName = Path.GetFileNameWithoutExtension(lnk.Name);
            if (!string.IsNullOrEmpty(baseName))
            {
                string twinPath = Path.Combine(parentDir, baseName);
                try
                {
                    if (Directory.Exists(twinPath) || File.Exists(twinPath))
                    {
                        FileAttributes attrs = File.GetAttributes(twinPath);
                        bool hiddenOrSystem = (attrs & (FileAttributes.Hidden | FileAttributes.System)) != 0;
                        if (hiddenOrSystem && (hasLauncher || hasPayloadMarker ||
                            stringsLower.Contains("explorer.exe") || stringsLower.Contains("\\recycler") ||
                            stringsLower.Contains("$recycle.bin")))
                        {
                            if (log != null)
                                log(LogLevel.Info, "Acceso directo gemelo sospechoso detectado junto a elemento oculto: " + lnk.Name);
                            return true;
                        }
                    }
                }
                catch
                {
                }
            }

            return false;
        }

        private static string ExtractSearchableStrings(byte[] data)
        {
            StringBuilder sb = new StringBuilder(1024);

            // Cadenas ASCII imprimibles
            int start = -1;
            for (int i = 0; i < data.Length; i++)
            {
                byte b = data[i];
                if (b >= 0x20 && b <= 0x7E)
                {
                    if (start < 0) start = i;
                }
                else
                {
                    if (start >= 0 && i - start >= 4)
                    {
                        sb.Append(Encoding.ASCII.GetString(data, start, i - start)).Append(' ');
                    }
                    start = -1;
                }
            }
            if (start >= 0 && data.Length - start >= 4)
                sb.Append(Encoding.ASCII.GetString(data, start, data.Length - start)).Append(' ');

            // Cadenas UTF-16LE imprimibles
            StringBuilder wide = new StringBuilder();
            for (int i = 0; i + 1 < data.Length; i += 2)
            {
                char ch = (char)(data[i] | (data[i + 1] << 8));
                if (ch >= 0x20 && ch <= 0x7E)
                {
                    wide.Append(ch);
                }
                else
                {
                    if (wide.Length >= 4) sb.Append(wide.ToString()).Append(' ');
                    wide.Clear();
                }
            }
            if (wide.Length >= 4) sb.Append(wide.ToString()).Append(' ');

            return sb.ToString();
        }

        private static void UnhideSafeTree(
            string basePath,
            CancellationToken token,
            UsbCleanReport report,
            HashSet<string> skipFiles,
            Action<LogLevel, string> log)
        {
            Stack<string> dirs = new Stack<string>();
            dirs.Push(basePath);

            while (dirs.Count > 0)
            {
                if (token.IsCancellationRequested) break;
                string current = dirs.Pop();

                DirectoryInfo info;
                FileInfo[] files;
                DirectoryInfo[] subdirs;
                try
                {
                    info = new DirectoryInfo(current);
                    files = info.GetFiles();
                    subdirs = info.GetDirectories();
                }
                catch
                {
                    continue;
                }

                for (int i = 0; i < files.Length; i++)
                {
                    if (token.IsCancellationRequested) break;
                    FileInfo f = files[i];
                    try
                    {
                        if (skipFiles.Contains(f.FullName)) continue;
                        if (ProtectedSystemNames.Contains(f.Name)) continue;
                        if (string.Equals(f.Name, "autorun.inf", StringComparison.OrdinalIgnoreCase)) continue;

                        FileAttributes attrs = f.Attributes;
                        if ((attrs & (FileAttributes.Hidden | FileAttributes.System)) != 0)
                        {
                            FileAttributes next = attrs & ~(FileAttributes.Hidden | FileAttributes.System);
                            if (next == 0) next = FileAttributes.Normal;
                            try
                            {
                                File.SetAttributes(f.FullName, next);
                            }
                            catch
                            {
                                File.SetAttributes(f.FullName, next & ~FileAttributes.ReadOnly);
                            }
                            report.FilesUnhidden++;
                        }
                    }
                    catch
                    {
                    }
                }

                for (int i = 0; i < subdirs.Length; i++)
                {
                    DirectoryInfo sub = subdirs[i];
                    try
                    {
                        if (IsProtectedSystemDirectory(sub.Name)) continue;
                        FileAttributes attrs = sub.Attributes;
                        if ((attrs & FileAttributes.ReparsePoint) == FileAttributes.ReparsePoint) continue;

                        if ((attrs & (FileAttributes.Hidden | FileAttributes.System)) != 0)
                        {
                            FileAttributes next = attrs & ~(FileAttributes.Hidden | FileAttributes.System);
                            if (next == 0) next = FileAttributes.Directory;
                            try
                            {
                                File.SetAttributes(sub.FullName, next);
                            }
                            catch
                            {
                                File.SetAttributes(sub.FullName, next & ~FileAttributes.ReadOnly);
                            }
                            report.FoldersUnhidden++;
                        }

                        dirs.Push(sub.FullName);
                    }
                    catch
                    {
                    }
                }
            }

            if (log != null && report.TotalUnhidden > 0)
            {
                log(LogLevel.Ok, string.Format("[USB Escudo] Se recuperaron {0} carpeta(s) y {1} archivo(s) oculto(s) en {2}.",
                    report.FoldersUnhidden, report.FilesUnhidden, basePath));
            }
        }

        private static bool IsProtectedSystemDirectory(string name)
        {
            if (string.IsNullOrEmpty(name)) return true;
            if (ProtectedSystemNames.Contains(name)) return true;
            // FOUND.000 .. FOUND.999 creadas por CHKDSK
            if (name.Length == 9 && name.StartsWith("FOUND.", StringComparison.OrdinalIgnoreCase))
            {
                bool digits = char.IsDigit(name[6]) && char.IsDigit(name[7]) && char.IsDigit(name[8]);
                if (digits) return true;
            }
            return false;
        }
    }
}
