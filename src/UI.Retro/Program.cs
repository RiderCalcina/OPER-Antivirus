using System;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;
using OpenPER.Core.Monitor;
using OpenPER.Core.Storage;

namespace OpenPER.UI.Retro
{
    internal static class Program
    {
        internal static readonly int RestoreMessageId = RegisterWindowMessage("OpenPER_RestoreMainWindow_v1");

        private static readonly IntPtr HWND_BROADCAST = new IntPtr(0xFFFF);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegisterWindowMessage(string lpString);

        [DllImport("user32.dll")]
        private static extern bool PostMessage(IntPtr hWnd, int Msg, IntPtr wParam, IntPtr lParam);

        [STAThread]
        private static void Main(string[] args)
        {
            bool serviceMode = false;
            bool startInTray = false;
            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    if (string.Equals(args[i], "--service", StringComparison.OrdinalIgnoreCase))
                        serviceMode = true;
                    else if (string.Equals(args[i], "--tray", StringComparison.OrdinalIgnoreCase))
                        startInTray = true;
                }
            }

            if (serviceMode)
            {
                AppLog.Init("resident");
                ServiceBase.Run(new ServiceBase[] { new ClamGuardService() });
                return;
            }

            if (!Elevation.IsElevated && !Elevation.IsDisabled(args))
            {
                if (!Elevation.IsRetry(args))
                {
                    bool canceled;
                    if (Elevation.RelaunchElevated(args, out canceled)) return;
                    if (canceled)
                    {
                        MessageBox.Show(
                            "OPER Antivirus necesita permisos de administrador para gestionar ClamAV, cuarentena y el servicio residente.",
                            "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return;
                    }
                }

                MessageBox.Show(
                    "Ejecuta OPER Antivirus como administrador (UAC) para habilitar todas las funciones.",
                    "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            Application.SetHighDpiMode(HighDpiMode.SystemAware);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += delegate(object sender, ThreadExceptionEventArgs e)
            {
                AppLog.Error("Error UI: " + e.Exception);
                MessageBox.Show("Error inesperado:\n\n" + e.Exception.Message,
                    "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Error);
            };

            bool created;
            using (Mutex mutex = new Mutex(true, @"Local\OpenPERGui", out created))
            {
                if (!created)
                {
                    if (RestoreMessageId != 0)
                    {
                        PostMessage(HWND_BROADCAST, RestoreMessageId, IntPtr.Zero, IntPtr.Zero);
                    }
                    else
                    {
                        MessageBox.Show("OPER Antivirus ya se encuentra abierto.",
                            "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    return;
                }

                AppPaths.EnsureLayout();
                AppLog.Init("openper");
                Application.Run(new MainForm(startInTray));
                try { mutex.ReleaseMutex(); } catch { }
            }
        }
    }
}
