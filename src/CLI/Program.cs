using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using OpenPER.Core.ClamAV;
using OpenPER.Core.Monitor;
using OpenPER.Core.Storage;

namespace OpenPER.CLI
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            AppPaths.EnsureLayout();
            AppLog.Init("percli");

            if (args == null || args.Length == 0)
            {
                PrintHelp();
                return 0;
            }

            string first = args[0].Trim();
            if (IsHelpArg(first))
            {
                PrintHelp();
                return 0;
            }

            using (CancellationTokenSource cts = new CancellationTokenSource())
            {
                Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
                {
                    e.Cancel = true;
                    if (!cts.IsCancellationRequested)
                    {
                        Console.Error.WriteLine("[!] Cancelando operación...");
                        cts.Cancel();
                    }
                };

                string cmd = first.ToLowerInvariant();
                if (cmd == "status" || cmd == "estado")
                    return RunStatus();
                if (cmd == "update" || cmd == "actualizar")
                    return RunUpdate(cts.Token);
                if (cmd == "install-clamav")
                    return RunInstallClamAv(cts.Token);
                if (cmd == "vacuna" || cmd == "service")
                    return RunVacuna(SliceArgs(args, 1));
                if (cmd == "quarantine" || cmd == "cuarentena")
                    return RunQuarantine(SliceArgs(args, 1));
                if (cmd == "ioc")
                    return RunIoc(SliceArgs(args, 1), cts.Token);
                if (cmd == "firewall" || cmd == "cortafuegos")
                    return RunFirewall(SliceArgs(args, 1));
                if (cmd == "scan" || cmd == "explorar")
                    return RunScan(SliceArgs(args, 1), cts.Token);

                // Compatibilidad directa estilo PERD.EXE: percli C:\ruta /R /GR=reporte.txt
                if (Directory.Exists(first) || File.Exists(first) || first.StartsWith("/"))
                    return RunScan(args, cts.Token);

                Console.Error.WriteLine("Comando desconocido: " + first);
                Console.Error.WriteLine("Usa 'percli --help' o 'percli /?' para ver la ayuda.");
                return 2;
            }
        }

        private static bool IsHelpArg(string arg)
        {
            string l = arg.ToLowerInvariant();
            return l == "help" || l == "--help" || l == "-h" || l == "/?" || l == "/h";
        }

        private static string[] SliceArgs(string[] args, int start)
        {
            if (args == null || start >= args.Length) return Array.Empty<string>();
            string[] result = new string[args.Length - start];
            Array.Copy(args, start, result, 0, result.Length);
            return result;
        }

        private static void PrintBanner(bool quiet)
        {
            if (quiet) return;
            Console.WriteLine("=================================================================");
            Console.WriteLine("  OPER Antivirus CLI (percli) v" + AppPaths.ProductVersion + " - OpenPER Homenaje PERD");
            Console.WriteLine("  Motor libre ClamAV + Core OpenPER (sin afiliacion a PER SYSTEMS)");
            Console.WriteLine("=================================================================");
        }

        private static void PrintHelp()
        {
            PrintBanner(false);
            Console.WriteLine("Uso:");
            Console.WriteLine("  percli scan <ruta...> [opciones]");
            Console.WriteLine("  percli <ruta...> [modificadores estilo PERD.EXE]");
            Console.WriteLine("  percli status");
            Console.WriteLine("  percli update");
            Console.WriteLine("  percli install-clamav");
            Console.WriteLine("  percli vacuna <status|install|start|stop|uninstall>");
            Console.WriteLine("  percli quarantine <list|restore <num|id> [--overwrite]|delete <num|id>>");
            Console.WriteLine("  percli ioc <status|update|scan>");
            Console.WriteLine("  percli firewall <status|active|allowall|blockall>");
            Console.WriteLine();
            Console.WriteLine("Opciones de 'scan' (modernas y equivalentes clasicos PERD.EXE):");
            Console.WriteLine("  /R,  --quarantine          Mover detecciones a cuarentena cifrada AES+DPAPI");
            Console.WriteLine("  /NR, --no-quarantine       Solo informar sin mover archivos");
            Console.WriteLine("  /Z,  --archives            Explorar archivos comprimidos (--no-archives para omitir)");
            Console.WriteLine("  /H,  --heuristics          Activar Wise Heuristics (--no-heuristics para desactivar)");
            Console.WriteLine("  /PUA,--pua                 Detectar Spyware/Adware PUA (--no-pua para desactivar)");
            Console.WriteLine("  /ALL,--all-files           Explorar todos los archivos (--fast para modo rapido)");
            Console.WriteLine("  /NS, --quiet               Modo silencioso (solo muestra amenazas y resumen)");
            Console.WriteLine("  /NN, --no-names            Ocultar progreso archivo por archivo");
            Console.WriteLine("  /GR[=archivo], --report=   Guardar reporte en archivo (defecto: perrpt.txt)");
            Console.WriteLine("  /AR[=archivo], --append=   Anexar reporte en archivo existente");
            Console.WriteLine("       --json                Emitir resumen en formato JSON");
            Console.WriteLine();
            Console.WriteLine("Codigos de salida: 0 = limpio/ok | 1 = amenaza detectada | 2 = error | 3 = cancelado");
        }

        private static int RunStatus()
        {
            AppSettings settings = AppSettings.Load();
            EngineInfo engine = ClamAv.QueryEngine(settings);
            SignatureInfo sigs = ClamAv.GetSignatureInfo(AppPaths.DatabaseDir);
            AppState state = StateStore.Load();
            ResidentState svcState = ResidentService.GetState();
            bool clamdAlive = ClamAv.Ping(settings.ClamdPort, 700);
            int quarantineCount = QuarantineStore.List().Count;
            int iocCount = IocStore.LocalIndicatorCount();

            PrintBanner(false);
            Console.WriteLine("Motor ClamAV      : " + (string.IsNullOrEmpty(engine.Version) ? "No instalado" : "ClamAV " + engine.Version));
            Console.WriteLine("Base de firmas    : " + (sigs.TotalBytes > 0 ? sigs.DateText + " (" + AppPaths.FormatBytes(sigs.TotalBytes) + ")" : "Sin firmas en " + AppPaths.DatabaseDir));
            Console.WriteLine("Ultima actualiz.  : " + FormatUtc(state.LastUpdateUtc));
            Console.WriteLine("Daemon clamd      : " + (clamdAlive ? "Activo (TCP 127.0.0.1:" + settings.ClamdPort + ")" : "Inactivo (se usara clamscan local)"));
            Console.WriteLine("Vacuna (servicio) : " + ResidentService.DescribeState(svcState));
            Console.WriteLine("Cuarentena        : " + quarantineCount + " archivo(s)");
            Console.WriteLine("Indicadores STIX2 : " + iocCount);
            Console.WriteLine("Windows Defender  : " + (Defender.HasPendingRestore() ? "Pausado por OpenPER" : "Estandar"));
            Console.WriteLine("Datos OpenPER     : " + AppPaths.DataDir);
            return 0;
        }

        private static int RunScan(string[] args, CancellationToken token)
        {
            AppSettings settings = AppSettings.Load();
            List<string> targets = new List<string>();
            bool quiet = false;
            bool noNames = false;
            bool jsonOutput = false;
            string reportPath = null;
            bool appendReport = false;

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (string.IsNullOrWhiteSpace(a)) continue;
                string lower = a.ToLowerInvariant();

                if (IsHelpArg(lower))
                {
                    PrintHelp();
                    return 0;
                }
                if (lower == "/r" || lower == "--quarantine") { settings.AutoQuarantine = true; continue; }
                if (lower == "/nr" || lower == "--no-quarantine") { settings.AutoQuarantine = false; continue; }
                if (lower == "/z" || lower == "--archives") { settings.ScanArchives = true; continue; }
                if (lower == "--no-archives") { settings.ScanArchives = false; continue; }
                if (lower == "/h" || lower == "--heuristics") { settings.WiseHeuristics = true; continue; }
                if (lower == "--no-heuristics") { settings.WiseHeuristics = false; continue; }
                if (lower == "/pua" || lower == "--pua") { settings.DetectPua = true; continue; }
                if (lower == "--no-pua") { settings.DetectPua = false; continue; }
                if (lower == "/all" || lower == "--all-files") { settings.ScanAllFiles = true; continue; }
                if (lower == "--fast") { settings.ScanAllFiles = false; continue; }
                if (lower == "/ns" || lower == "--quiet") { quiet = true; continue; }
                if (lower == "/nn" || lower == "--no-names") { noNames = true; continue; }
                if (lower == "--json") { jsonOutput = true; quiet = true; continue; }

                if (lower == "/gr") { reportPath = "perrpt.txt"; appendReport = false; continue; }
                if (lower == "/ar") { reportPath = "perrpt.txt"; appendReport = true; continue; }
                if (lower.StartsWith("/gr=") || lower.StartsWith("--report="))
                {
                    reportPath = a.Substring(a.IndexOf('=') + 1).Trim('"');
                    appendReport = false;
                    continue;
                }
                if (lower.StartsWith("/ar=") || lower.StartsWith("--append="))
                {
                    reportPath = a.Substring(a.IndexOf('=') + 1).Trim('"');
                    appendReport = true;
                    continue;
                }
                if ((lower == "--report" || lower == "--append") && i + 1 < args.Length)
                {
                    reportPath = args[++i].Trim('"');
                    appendReport = (lower == "--append");
                    continue;
                }

                // Modificadores históricos DOS sin equivalente fisico MBR/boot en Windows moderno
                if (lower == "/m" || lower == "/b" || lower == "/mbr" || lower == "/nd" || lower == "/nh")
                {
                    if (!quiet) Console.Error.WriteLine("[AVISO] Parametro DOS '" + a + "' ignorado en Windows moderno.");
                    continue;
                }

                if (a.StartsWith("-") || a.StartsWith("/"))
                {
                    Console.Error.WriteLine("Opcion no reconocida: " + a);
                    return 2;
                }

                targets.Add(a);
            }

            if (targets.Count == 0)
            {
                Console.Error.WriteLine("Error: debes indicar al menos un archivo, carpeta o unidad.");
                return 2;
            }

            PrintBanner(quiet);
            if (!quiet)
            {
                Console.WriteLine("Objetivos   : " + string.Join(", ", targets));
                Console.WriteLine("Opciones    : Cuarentena=" + BoolLabel(settings.AutoQuarantine) +
                    " | Todos=" + BoolLabel(settings.ScanAllFiles) +
                    " | Comprimidos=" + BoolLabel(settings.ScanArchives) +
                    " | Heuristica=" + BoolLabel(settings.WiseHeuristics) +
                    " | PUA=" + BoolLabel(settings.DetectPua));
            }

            long lastPrinted = -1;
            var progress = new Progress<ScanProgress>(p =>
            {
                if (quiet || noNames || p == null) return;
                if (p.Files != lastPrinted && (p.Files % 25 == 0 || p.Files <= 5))
                {
                    lastPrinted = p.Files;
                    Console.WriteLine("[{0}%] ({1}/{2}) {3}", p.Percent, p.Files, p.TotalFiles,
                        string.IsNullOrEmpty(p.CurrentFile) ? p.Phase : p.CurrentFile);
                }
            });

            List<string> logLines = new List<string>();
            ScanResult res = Scanner.Scan(settings, targets, token, progress, delegate(LogLevel lvl, string msg)
            {
                logLines.Add(msg);
                if (lvl == LogLevel.Threat)
                    Console.WriteLine("[AMENAZA] " + msg);
                else if (lvl == LogLevel.Error)
                    Console.Error.WriteLine("[ERROR] " + msg);
                else if (!quiet)
                    Console.WriteLine("[" + lvl.ToString().ToUpperInvariant() + "] " + msg);
            });

            int quarantined = 0;
            List<string> threatDetails = new List<string>();
            if (res.Threats.Count > 0)
            {
                foreach (ScanThreat t in res.Threats)
                {
                    string action = "Detectado";
                    if (settings.AutoQuarantine)
                    {
                        QuarantineResult qr = QuarantineStore.QuarantineFile(t.Path, t.Signature);
                        if (qr.Success)
                        {
                            quarantined++;
                            action = "Cuarentena (" + (qr.Entry != null ? qr.Entry.Id : "OK") + ")";
                        }
                        else
                        {
                            action = "Error cuarentena: " + qr.Error;
                        }
                    }
                    string line = string.Format("{0} -> {1} [{2}]", t.Path, t.Signature, action);
                    threatDetails.Add(line);
                    if (!quiet || action.StartsWith("Cuarentena"))
                        Console.WriteLine("  * " + line);
                }
            }

            if (!string.IsNullOrEmpty(reportPath))
            {
                WriteScanReport(reportPath, appendReport, targets, res, quarantined, threatDetails, quiet);
            }

            if (jsonOutput)
            {
                PrintScanJson(res, quarantined);
            }
            else
            {
                Console.WriteLine("-----------------------------------------------------------------");
                Console.WriteLine(string.Format("Resumen ({0}): Items={1} | Infectados={2} | Cuarentena={3} | Errores={4} | Duracion={5:0.0} s",
                    res.Engine, res.FilesScanned, res.Threats.Count, quarantined, res.Errors, res.Duration.TotalSeconds));
                if (res.Failed && !string.IsNullOrEmpty(res.Error))
                    Console.Error.WriteLine("Estado: ERROR - " + res.Error);
            }

            if (res.Canceled) return 3;
            if (res.Failed) return 2;
            if (res.Threats.Count > 0) return 1;
            return 0;
        }

        private static void WriteScanReport(
            string reportPath,
            bool append,
            List<string> targets,
            ScanResult res,
            int quarantined,
            List<string> threatDetails,
            bool quiet)
        {
            try
            {
                string full = Path.GetFullPath(reportPath);
                string parent = Path.GetDirectoryName(full);
                if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);

                StringBuilder sb = new StringBuilder();
                sb.AppendLine("OpenPER Antivirus CLI - Reporte de Exploracion");
                sb.AppendLine("Fecha: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine("Motor: " + res.Engine);
                sb.AppendLine("Objetivos: " + string.Join(", ", targets));
                sb.AppendLine(string.Format("Items={0} | Infectados={1} | Cuarentena={2} | Errores={3} | Duracion={4:0.0}s",
                    res.FilesScanned, res.Threats.Count, quarantined, res.Errors, res.Duration.TotalSeconds));
                if (threatDetails.Count > 0)
                {
                    sb.AppendLine("Detecciones:");
                    foreach (string line in threatDetails) sb.AppendLine("  - " + line);
                }
                sb.AppendLine();

                if (append) File.AppendAllText(full, sb.ToString(), Encoding.UTF8);
                else File.WriteAllText(full, sb.ToString(), Encoding.UTF8);

                if (!quiet) Console.WriteLine("Reporte guardado en: " + full);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[ERROR] No se pudo escribir el reporte '" + reportPath + "': " + ex.Message);
            }
        }

        private static void PrintScanJson(ScanResult res, int quarantined)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append('{');
            sb.Append("\"engine\":\"").Append(EscapeJson(res.Engine)).Append("\",");
            sb.Append("\"filesScanned\":").Append(res.FilesScanned).Append(',');
            sb.Append("\"skippedFiles\":").Append(res.SkippedFiles).Append(',');
            sb.Append("\"threatsCount\":").Append(res.Threats.Count).Append(',');
            sb.Append("\"quarantined\":").Append(quarantined).Append(',');
            sb.Append("\"errors\":").Append(res.Errors).Append(',');
            sb.Append("\"durationSeconds\":").Append(res.Duration.TotalSeconds.ToString("0.00", System.Globalization.CultureInfo.InvariantCulture)).Append(',');
            sb.Append("\"failed\":").Append(res.Failed ? "true" : "false").Append(',');
            sb.Append("\"canceled\":").Append(res.Canceled ? "true" : "false").Append(',');
            sb.Append("\"error\":\"").Append(EscapeJson(res.Error)).Append("\",");
            sb.Append("\"threats\":[");
            for (int i = 0; i < res.Threats.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append("{\"path\":\"").Append(EscapeJson(res.Threats[i].Path))
                  .Append("\",\"signature\":\"").Append(EscapeJson(res.Threats[i].Signature)).Append("\"}");
            }
            sb.Append("]}");
            Console.WriteLine(sb.ToString());
        }

        private static int RunUpdate(CancellationToken token)
        {
            AppSettings settings = AppSettings.Load();
            PrintBanner(false);
            Console.WriteLine("Ejecutando freshclam...");
            UpdateResult res = ClamAv.RunFreshclam(settings, token, line => Console.WriteLine("  " + line));
            Console.WriteLine("Resultado: " + res.Message);
            if (res.Canceled) return 3;
            return res.Success ? 0 : 2;
        }

        private static int RunInstallClamAv(CancellationToken token)
        {
            if (!Elevation.IsElevated)
            {
                Console.Error.WriteLine("Error: instalar ClamAV requiere una consola ejecutada como Administrador.");
                return 2;
            }
            AppSettings settings = AppSettings.Load();
            var prog = new Progress<InstallProgress>(p => Console.WriteLine("[{0}%] {1}", p.Percent, p.Stage));
            InstallResult res = ClamInstaller.Install(settings, prog, token, (lvl, msg) => Console.WriteLine(msg));
            Console.WriteLine(res.Message);
            if (res.Canceled) return 3;
            return res.Success ? 0 : 2;
        }

        private static int RunVacuna(string[] args)
        {
            string action = args.Length > 0 ? args[0].ToLowerInvariant() : "status";
            if (action == "status" || action == "estado")
            {
                ResidentState s = ResidentService.GetState();
                Console.WriteLine("Vacuna (OpenPERResident): " + ResidentService.DescribeState(s));
                return 0;
            }
            if (!Elevation.IsElevated)
            {
                Console.Error.WriteLine("Error: gestionar el servicio OpenPERResident requiere consola como Administrador.");
                return 2;
            }

            string err = string.Empty;
            bool ok = false;
            if (action == "install") ok = ResidentService.Install(out err);
            else if (action == "start") ok = ResidentService.Start(out err);
            else if (action == "stop") ok = ResidentService.Stop(out err);
            else if (action == "uninstall") ok = ResidentService.Uninstall(out err);
            else
            {
                Console.Error.WriteLine("Subcomando vacuna invalido: " + action);
                return 2;
            }

            if (!ok)
            {
                Console.Error.WriteLine("Error: " + err);
                return 2;
            }
            Console.WriteLine("Vacuna '" + action + "': OK (" + ResidentService.DescribeState(ResidentService.GetState()) + ")");
            return 0;
        }

        private static int RunQuarantine(string[] args)
        {
            string action = args.Length > 0 ? args[0].ToLowerInvariant() : "list";
            List<QuarantineEntry> entries = QuarantineStore.List();

            if (action == "list")
            {
                Console.WriteLine("Elementos en cuarentena: " + entries.Count);
                for (int i = 0; i < entries.Count; i++)
                {
                    QuarantineEntry e = entries[i];
                    Console.WriteLine("[{0}] {1} | {2} | {3} | {4} | {5}",
                        i + 1, e.Id, e.DateText, e.ThreatName, e.SizeText, e.OriginalPath);
                }
                return 0;
            }

            if (args.Length < 2)
            {
                Console.Error.WriteLine("Indica el numero de indice o el ID de cuarentena.");
                return 2;
            }

            QuarantineEntry target = FindQuarantineEntry(entries, args[1]);
            if (target == null)
            {
                Console.Error.WriteLine("No se encontro la entrada de cuarentena: " + args[1]);
                return 2;
            }

            string err;
            if (action == "restore")
            {
                bool overwrite = args.Length > 2 && string.Equals(args[2], "--overwrite", StringComparison.OrdinalIgnoreCase);
                if (!QuarantineStore.Restore(target, overwrite, out err))
                {
                    Console.Error.WriteLine("Error al restaurar: " + err);
                    return 2;
                }
                Console.WriteLine("Restaurado: " + target.OriginalPath);
                return 0;
            }
            if (action == "delete")
            {
                if (!QuarantineStore.DeleteEntry(target, out err))
                {
                    Console.Error.WriteLine("Error al eliminar: " + err);
                    return 2;
                }
                Console.WriteLine("Eliminado permanentemente: " + target.OriginalPath);
                return 0;
            }

            Console.Error.WriteLine("Subcomando quarantine invalido: " + action);
            return 2;
        }

        private static QuarantineEntry FindQuarantineEntry(List<QuarantineEntry> entries, string token)
        {
            int idx;
            if (int.TryParse(token, out idx) && idx >= 1 && idx <= entries.Count)
                return entries[idx - 1];
            return entries.Find(e => string.Equals(e.Id, token, StringComparison.OrdinalIgnoreCase));
        }

        private static int RunIoc(string[] args, CancellationToken token)
        {
            string action = args.Length > 0 ? args[0].ToLowerInvariant() : "status";
            if (action == "status")
            {
                Console.WriteLine("Indicadores STIX2 locales: " + IocStore.LocalIndicatorCount());
                return 0;
            }
            if (action == "update")
            {
                var prog = new Progress<IocProgress>(p => Console.WriteLine(p.Stage));
                int total = IocStore.DownloadAll(prog, token, (lvl, msg) => Console.WriteLine(msg));
                Console.WriteLine("Bases IOC descargadas: " + total + " | Indicadores: " + IocStore.LocalIndicatorCount());
                return token.IsCancellationRequested ? 3 : 0;
            }
            if (action == "scan")
            {
                var prog = new Progress<IocProgress>(p => Console.WriteLine(p.Stage));
                List<IocMatch> matches = IocStore.Search(prog, token, (lvl, msg) => Console.WriteLine(msg), null);
                Console.WriteLine("Coincidencias IOC encontradas: " + matches.Count);
                foreach (IocMatch m in matches)
                    Console.WriteLine("[ALERTA] " + m.Type + " = " + m.Indicator + " en " + m.Location);
                if (token.IsCancellationRequested) return 3;
                return matches.Count > 0 ? 1 : 0;
            }
            Console.Error.WriteLine("Subcomando ioc invalido: " + action);
            return 2;
        }

        private static int RunFirewall(string[] args)
        {
            string action = args.Length > 0 ? args[0].ToLowerInvariant() : "status";
            if (action == "status")
            {
                Console.WriteLine(Firewall.GetStatus());
                return 0;
            }
            if (!Elevation.IsElevated)
            {
                Console.Error.WriteLine("Error: modificar Windows Firewall requiere consola como Administrador.");
                return 2;
            }
            string err;
            if (!Firewall.SetMode(action, out err))
            {
                Console.Error.WriteLine("Error: " + err);
                return 2;
            }
            Console.WriteLine("Modo firewall aplicado: " + action);
            return 0;
        }

        private static string FormatUtc(string utc)
        {
            DateTime? dt = AppState.ParseUtc(utc);
            return dt.HasValue ? dt.Value.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss") : "nunca";
        }

        private static string BoolLabel(bool v) { return v ? "SI" : "NO"; }

        private static string EscapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return string.Empty;
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n");
        }
    }
}
