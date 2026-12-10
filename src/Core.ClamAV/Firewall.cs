using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

using OpenPER.Core.Storage;
namespace OpenPER.Core.ClamAV
{
    public static class Firewall
    {
        private static string StateFile
        {
            get { return Path.Combine(AppPaths.DataDir, "firewall-state.txt"); }
        }

        private static string NetshExe
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe"); }
        }

        public static bool IsElevated { get { return AppPaths.IsAdministrator(); } }

        public static bool RunNetshArgs(out string output, out string error, params string[] arguments)
        {
            output = string.Empty;
            error = string.Empty;
            try
            {
                ProcessResult r = Proc.RunArgs(NetshExe, arguments, null, 60000, System.Threading.CancellationToken.None);
                output = r.Output;
                error = r.Error;
                return r.ExitCode == 0;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static string GetStatus()
        {
            string output, error;
            if (RunNetshArgs(out output, out error, "advfirewall", "show", "allprofiles"))
                return output;
            return "Error: " + error;
        }

        public static bool SetMode(string mode, out string error)
        {
            error = string.Empty;
            if (!IsElevated)
            {
                error = "Se necesitan permisos de administrador para cambiar el cortafuegos.";
                return false;
            }
            string normalized = (mode ?? string.Empty).Trim().ToLowerInvariant();
            if (normalized != "allowall" && normalized != "blockall" && normalized != "active")
            {
                error = "Modo de firewall no válido. Usa: status, active, allowall o blockall.";
                return false;
            }

            if (normalized == "allowall")
            {
                FirewallState.RestoreEnabledRules();
                string o, e;
                if (!RunNetshArgs(out o, out e, "advfirewall", "set", "allprofiles", "state", "off"))
                {
                    error = string.IsNullOrEmpty(e) ? o : e;
                    return false;
                }
                return true;
            }
            if (normalized == "blockall")
            {
                string o, e;
                if (!RunNetshArgs(out o, out e, "advfirewall", "set", "allprofiles", "state", "on"))
                {
                    error = string.IsNullOrEmpty(e) ? o : e;
                    return false;
                }
                if (!RunNetshArgs(out o, out e, "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"))
                {
                    error = string.IsNullOrEmpty(e) ? o : e;
                    return false;
                }
                FirewallState.SaveEnabledRules();
                // Deshabilitar reglas existentes para que el bloqueo sea efectivo (estilo TinyWall)
                RunNetshArgs(out o, out e, "advfirewall", "firewall", "set", "rule", "all", "new", "enable=no");
                return true;
            }

            // active: bloquear entrantes, permitir salientes y restaurar solo reglas previas guardadas
            {
                FirewallState.RestoreEnabledRules();
                string o, e;
                if (!RunNetshArgs(out o, out e, "advfirewall", "set", "allprofiles", "state", "on"))
                {
                    error = string.IsNullOrEmpty(e) ? o : e;
                    return false;
                }
                if (!RunNetshArgs(out o, out e, "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"))
                {
                    error = string.IsNullOrEmpty(e) ? o : e;
                    return false;
                }
                return true;
            }
        }

        private static bool IsValidRuleName(string name)
        {
            if (string.IsNullOrWhiteSpace(name) || name.Length > 200) return false;
            for (int i = 0; i < name.Length; i++)
            {
                char c = name[i];
                if (char.IsControl(c) || c == '"') return false;
            }
            return true;
        }

        public static bool AddProgram(string name, string path, bool allow, out string error)
        {
            error = string.Empty;
            if (!IsValidRuleName(name)) { error = "Nombre de regla inválido."; return false; }
            if (string.IsNullOrWhiteSpace(path) || path.IndexOf('"') >= 0) { error = "Ruta de programa inválida."; return false; }
            string action = allow ? "allow" : "block";
            string o, e;
            if (!RunNetshArgs(out o, out e, "advfirewall", "firewall", "add", "rule",
                "name=" + name, "dir=in", "action=" + action, "program=" + path, "enable=yes"))
            {
                error = string.IsNullOrEmpty(e) ? o : e;
                return false;
            }
            RunNetshArgs(out o, out e, "advfirewall", "firewall", "add", "rule",
                "name=" + name + " (salida)", "dir=out", "action=" + action, "program=" + path, "enable=yes");
            return true;
        }

        public static bool RemoveProgram(string name, out string error)
        {
            error = string.Empty;
            if (!IsValidRuleName(name)) { error = "Nombre de regla inválido."; return false; }
            string o, e;
            RunNetshArgs(out o, out e, "advfirewall", "firewall", "delete", "rule", "name=" + name);
            RunNetshArgs(out o, out e, "advfirewall", "firewall", "delete", "rule", "name=" + name + " (salida)");
            return true;
        }

        public static bool AddPort(string name, int port, string protocol, bool allow, out string error)
        {
            error = string.Empty;
            if (!IsValidRuleName(name)) { error = "Nombre de regla inválido."; return false; }
            if (port < 1 || port > 65535) { error = "Puerto fuera de rango (1-65535)."; return false; }
            string proto = (protocol ?? string.Empty).Trim().ToUpperInvariant();
            if (proto != "TCP" && proto != "UDP") { error = "Protocolo inválido (usa TCP o UDP)."; return false; }

            string action = allow ? "allow" : "block";
            string portStr = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            string o, e;
            if (!RunNetshArgs(out o, out e, "advfirewall", "firewall", "add", "rule",
                "name=" + name, "dir=in", "action=" + action, "protocol=" + proto, "localport=" + portStr, "enable=yes"))
            {
                error = string.IsNullOrEmpty(e) ? o : e;
                return false;
            }
            RunNetshArgs(out o, out e, "advfirewall", "firewall", "add", "rule",
                "name=" + name + " (salida)", "dir=out", "action=" + action, "protocol=" + proto, "localport=" + portStr, "enable=yes");
            return true;
        }

        public static bool RemovePort(string name, out string error)
        {
            return RemoveProgram(name, out error);
        }

        public static List<string> ListRules()
        {
            List<string> result = new List<string>();
            string o, e;
            if (RunNetshArgs(out o, out e, "advfirewall", "firewall", "show", "rule", "name=all"))
            {
                string[] lines = o.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.IndexOf("Nombre de regla", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        line.IndexOf("Rule Name", StringComparison.OrdinalIgnoreCase) >= 0)
                        result.Add(line);
                }
            }
            return result;
        }
    }
}
