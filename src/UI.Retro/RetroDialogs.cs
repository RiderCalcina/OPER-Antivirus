using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using OpenPER.Core.ClamAV;
using OpenPER.Core.Storage;

namespace OpenPER.UI.Retro
{
    internal static class RetroTheme
    {
        public static readonly Color WindowBg = Color.FromArgb(240, 240, 240);
        public static readonly Color ClassicGray = Color.FromArgb(212, 208, 200);
        public static readonly Color PanelLight = Color.FromArgb(246, 244, 240);
        public static readonly Color HeaderCrimsonDark = Color.FromArgb(108, 0, 0);
        public static readonly Color HeaderCrimsonMid = Color.FromArgb(168, 12, 12);
        public static readonly Color HeaderCrimsonLight = Color.FromArgb(204, 24, 24);
        public static readonly Color SidebarBorder = Color.FromArgb(182, 182, 188);
        public static readonly Color ActiveLinkRed = Color.FromArgb(156, 0, 0);
        public static readonly Color AccentGreen = Color.FromArgb(0, 128, 0);
        public static readonly Color AccentRed = Color.FromArgb(176, 0, 0);
        public static readonly Font BaseFont = new Font("Tahoma", 8.25f, FontStyle.Regular);
        public static readonly Font BoldFont = new Font("Tahoma", 8.25f, FontStyle.Bold);
        public static readonly Font SectionFont = new Font("Tahoma", 9.5f, FontStyle.Bold);
        public static readonly Font WorkspaceTitleFont = new Font("Tahoma", 11f, FontStyle.Regular);
        public static readonly Font TitleFont = new Font("Trebuchet MS", 18f, FontStyle.Bold);

        public static void SetTip(ToolTip tip, Control control, string text)
        {
            if (tip == null || control == null) return;
            tip.SetToolTip(control, WrapToolTip(text, 54));
        }

        public static string WrapToolTip(string text, int maxLineLength = 54)
        {
            if (string.IsNullOrEmpty(text)) return string.Empty;
            if (text.Length <= maxLineLength || text.IndexOf('\n') >= 0) return text;

            // Reparte el texto en 2 o 3 filas equilibradas en longitud
            int linesCount = text.Length <= maxLineLength * 2 ? 2 : 3;
            int targetWidth = (int)Math.Ceiling(text.Length / (double)linesCount) + 4;
            if (targetWidth < 40) targetWidth = 40;

            string[] words = text.Split(' ');
            var sb = new System.Text.StringBuilder();
            int curLen = 0;

            for (int i = 0; i < words.Length; i++)
            {
                string w = words[i];
                if (curLen > 0 && curLen + 1 + w.Length > targetWidth)
                {
                    sb.AppendLine();
                    curLen = 0;
                }
                else if (curLen > 0)
                {
                    sb.Append(' ');
                    curLen++;
                }
                sb.Append(w);
                curLen += w.Length;
            }
            return sb.ToString();
        }
    }

    public sealed class PerAboutPanel : Panel
    {
        private readonly Label _lblEngineLine;
        private readonly Label _lblIssueDate;
        private readonly Label _lblVirusDate;
        private readonly Label _lblLicenseOwner;
        public Button AcceptActionButton { get; private set; }

        public PerAboutPanel(EngineInfo engine, SignatureInfo sigs, bool showAcceptButton)
        {
            BackColor = Color.White;
            Font = RetroTheme.BaseFont;
            Padding = new Padding(10, 0, 14, 10);

            TableLayoutPanel root = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 2,
                RowCount = 1,
                BackColor = Color.White,
                Margin = new Padding(0)
            };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            // Columna izquierda: banda vertical carmesi + 3 enlaces inferiores clasicos
            TableLayoutPanel leftCol = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 2,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.White,
                Margin = new Padding(0, 0, 16, 0)
            };
            leftCol.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            leftCol.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            leftCol.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            Panel crimsonRibbon = new Panel
            {
                Dock = DockStyle.Fill,
                MinimumSize = new Size(92, 230),
                Width = 92,
                BackColor = Color.White,
                Margin = new Padding(0, 0, 0, 10)
            };
            crimsonRibbon.Paint += delegate(object s, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                RetroArt.DrawVerticalCrimsonBanner(e.Graphics, crimsonRibbon.ClientRectangle, "OPER ANTIVIRUS®");
            };

            FlowLayoutPanel linksBox = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.White,
                Margin = new Padding(2, 4, 0, 2)
            };
            linksBox.Controls.Add(CreateRetroUrlLink(
                "github.com/ClamGuard",
                "https://github.com/davidcasascompetenciadigital-prog/ClamGuard"));
            linksBox.Controls.Add(CreateRetroUrlLink(
                "clamav.net (Motor GPLv2)",
                "https://www.clamav.net/"));
            linksBox.Controls.Add(CreateRetroUrlLink(
                "creativecommons.org/cc-by-sa",
                "https://creativecommons.org/licenses/by-sa/4.0/"));

            leftCol.Controls.Add(crimsonRibbon, 0, 0);
            leftCol.Controls.Add(linksBox, 0, 1);

            // Columna derecha: cabecera + boton Aceptar + fechas + caja Fixed3D + inspector
            TableLayoutPanel rightCol = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 4,
                BackColor = Color.White,
                Padding = new Padding(0, 12, 0, 0),
                Margin = new Padding(0)
            };
            rightCol.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            rightCol.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            rightCol.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            rightCol.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            rightCol.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            // Fila 1: Titulo version + bloque copyright/fechas a la izq, Aceptar arriba derecha
            TableLayoutPanel topRow = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                ColumnCount = 2,
                RowCount = 1,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Margin = new Padding(0, 0, 0, 12)
            };
            topRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            topRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topRow.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            FlowLayoutPanel infoFlow = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Margin = new Padding(0)
            };
            Label lblVersion = new Label
            {
                Text = "OPENPER ANTIVIRUS (OPER) VERSION " + AppPaths.ProductVersion,
                Font = new Font("Tahoma", 9.5f, FontStyle.Bold),
                ForeColor = Color.Black,
                AutoSize = true,
                Margin = new Padding(0, 0, 0, 6)
            };
            Label lblCopy1 = new Label
            {
                Text = "Proyecto OpenPER (OPER) · Sin afiliación a PER Systems S.A.",
                AutoSize = true,
                Margin = new Padding(0, 0, 0, 1)
            };
            _lblEngineLine = new Label
            {
                Text = "Base: repositorio ClamGuard · Motor: ClamAV",
                AutoSize = true,
                Margin = new Padding(0, 0, 0, 10)
            };
            _lblIssueDate = new Label
            {
                Text = "Fecha de emisión : -",
                AutoSize = true,
                Margin = new Padding(0, 0, 0, 2)
            };
            _lblVirusDate = new Label
            {
                Text = "Registro de virus : -",
                AutoSize = true,
                Margin = new Padding(0)
            };
            infoFlow.Controls.AddRange(new Control[] { lblVersion, lblCopy1, _lblEngineLine, _lblIssueDate, _lblVirusDate });

            topRow.Controls.Add(infoFlow, 0, 0);
            if (showAcceptButton)
            {
                AcceptActionButton = new Button
                {
                    Text = "Aceptar",
                    DialogResult = DialogResult.OK,
                    FlatStyle = FlatStyle.Standard,
                    BackColor = RetroTheme.ClassicGray,
                    UseVisualStyleBackColor = true,
                    AutoSize = true,
                    MinimumSize = new Size(92, 27),
                    Padding = new Padding(10, 2, 10, 2),
                    Margin = new Padding(10, 0, 0, 0)
                };
                topRow.Controls.Add(AcceptActionButton, 1, 0);
            }

            // Fila 2: Etiqueta "Este producto está licenciado a:"
            Label lblLicHeader = new Label
            {
                Text = "Este producto está licenciado a:",
                AutoSize = true,
                Margin = new Padding(0, 6, 0, 5)
            };

            // Fila 3: Caja clasica 3D hundida centrada
            Panel licBoxWrap = new Panel
            {
                Dock = DockStyle.Top,
                Height = 68,
                BorderStyle = BorderStyle.Fixed3D,
                BackColor = Color.White,
                Padding = new Padding(8, 6, 8, 6),
                Margin = new Padding(0, 0, 0, 6)
            };
            _lblLicenseOwner = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleCenter,
                BackColor = Color.White,
                ForeColor = Color.FromArgb(30, 30, 35)
            };
            licBoxWrap.Controls.Add(_lblLicenseOwner);

            // Fila 4: Dibujo retro del detective en la esquina inferior derecha
            Panel inspectorCanvas = new Panel
            {
                Dock = DockStyle.Fill,
                MinimumSize = new Size(120, 106),
                BackColor = Color.White,
                Margin = new Padding(0)
            };
            inspectorCanvas.Paint += delegate(object s, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                RetroArt.DrawInspectorPortrait(e.Graphics, inspectorCanvas.ClientRectangle);
            };

            rightCol.Controls.Add(topRow, 0, 0);
            rightCol.Controls.Add(lblLicHeader, 0, 1);
            rightCol.Controls.Add(licBoxWrap, 0, 2);
            rightCol.Controls.Add(inspectorCanvas, 0, 3);

            root.Controls.Add(leftCol, 0, 0);
            root.Controls.Add(rightCol, 1, 0);
            Controls.Add(root);

            UpdateData(engine, sigs);
        }

        public void UpdateData(EngineInfo engine, SignatureInfo sigs)
        {
            CultureInfo es = CultureInfo.GetCultureInfo("es-ES");
            DateTime buildDate = DateTime.Now;
            try
            {
                string exe = Environment.ProcessPath;
                if (!string.IsNullOrEmpty(exe) && File.Exists(exe))
                    buildDate = File.GetLastWriteTime(exe);
            }
            catch
            {
            }

            string engVer = (engine == null || string.IsNullOrEmpty(engine.Version))
                ? "no detectado"
                : "ClamAV " + engine.Version;

            string sigText = (sigs == null || !sigs.Date.HasValue)
                ? "sin base descargada"
                : FormatClassicSpanishDate(sigs.Date.Value, es) + " (" + AppPaths.FormatBytes(sigs.TotalBytes) + ")";

            _lblEngineLine.Text = "Base: repositorio ClamGuard · Motor: " + engVer;
            _lblIssueDate.Text = "Fecha de emisión : " + FormatClassicSpanishDate(buildDate, es);
            _lblVirusDate.Text = "Registro de virus : " + sigText;

            string owner = Environment.UserName;
            string host = Environment.MachineName;
            _lblLicenseOwner.Text =
                owner + " (" + host + ")\r\n" +
                "OPENPER (OPER) COMMUNITY · CC BY-SA 4.0 / GPLv2";
        }

        private static string FormatClassicSpanishDate(DateTime date, CultureInfo es)
        {
            string raw = date.ToString("dddd d 'de' MMMM 'del' yyyy", es);
            if (string.IsNullOrEmpty(raw)) return "-";
            return char.ToUpper(raw[0], es) + raw.Substring(1);
        }

        private static LinkLabel CreateRetroUrlLink(string label, string url)
        {
            LinkLabel lnk = new LinkLabel
            {
                Text = label,
                AutoSize = true,
                LinkColor = Color.FromArgb(128, 36, 36),
                ActiveLinkColor = RetroTheme.AccentRed,
                VisitedLinkColor = Color.FromArgb(95, 25, 25),
                Font = new Font("Tahoma", 8f),
                Margin = new Padding(0, 1, 0, 1)
            };
            lnk.Click += delegate
            {
                try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
            };
            return lnk;
        }
    }

    public sealed class AboutDialog : Form
    {
        public AboutDialog(EngineInfo engine, SignatureInfo sigs)
        {
            Text = "Acerca de OpenPER Antivirus (OPER)";
            AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(585, 435);
            BackColor = Color.White;
            Font = RetroTheme.BaseFont;

            PerAboutPanel card = new PerAboutPanel(engine, sigs, showAcceptButton: true)
            {
                Dock = DockStyle.Fill
            };
            AcceptButton = card.AcceptActionButton;
            Controls.Add(card);
        }
    }

    public sealed class NewTaskDialog : Form
    {
        private readonly TextBox _txtName;
        private readonly ComboBox _cmbFreq;
        private readonly DateTimePicker _dtpTime;
        private readonly TextBox _txtPath;

        public ScheduledScanTask ResultTask { get; private set; }

        public NewTaskDialog(string defaultPath)
        {
            Text = "Nueva Tarea Programada";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(430, 210);
            BackColor = RetroTheme.WindowBg;
            Font = RetroTheme.BaseFont;

            Label lblName = new Label { Text = "Nombre de tarea:", Location = new Point(14, 18), AutoSize = true };
            _txtName = new TextBox { Location = new Point(135, 15), Width = 275, Text = "Análisis diario programado" };

            Label lblFreq = new Label { Text = "Frecuencia:", Location = new Point(14, 52), AutoSize = true };
            _cmbFreq = new ComboBox
            {
                Location = new Point(135, 49),
                Width = 135,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            _cmbFreq.Items.AddRange(new object[] { "Diario", "Semanal", "Manual" });
            _cmbFreq.SelectedIndex = 0;

            Label lblTime = new Label { Text = "Hora (HH:mm):", Location = new Point(280, 52), AutoSize = true };
            _dtpTime = new DateTimePicker
            {
                Location = new Point(355, 49),
                Width = 55,
                Format = DateTimePickerFormat.Custom,
                CustomFormat = "HH:mm",
                ShowUpDown = true
            };

            Label lblPath = new Label { Text = "Ruta objetivo:", Location = new Point(14, 88), AutoSize = true };
            _txtPath = new TextBox { Location = new Point(135, 85), Width = 215, Text = defaultPath ?? @"C:\" };
            Button btnBrowse = new Button { Text = "...", Location = new Point(356, 84), Width = 54, Height = 23 };
            btnBrowse.Click += delegate
            {
                using (FolderBrowserDialog fbd = new FolderBrowserDialog())
                {
                    if (fbd.ShowDialog(this) == DialogResult.OK) _txtPath.Text = fbd.SelectedPath;
                }
            };

            Button btnSave = new Button { Text = "Guardar", Location = new Point(242, 165), Width = 80, Height = 26 };
            Button btnCancel = new Button { Text = "Cancelar", Location = new Point(330, 165), Width = 80, Height = 26, DialogResult = DialogResult.Cancel };
            btnSave.Click += delegate
            {
                if (string.IsNullOrWhiteSpace(_txtName.Text) || string.IsNullOrWhiteSpace(_txtPath.Text))
                {
                    MessageBox.Show(this, "Indica un nombre y una ruta válida.", "Tareas", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                ResultTask = new ScheduledScanTask
                {
                    Name = _txtName.Text.Trim(),
                    Frequency = _cmbFreq.SelectedItem.ToString(),
                    RunTime = _dtpTime.Value.ToString("HH:mm"),
                    Targets = new List<string> { _txtPath.Text.Trim() },
                    Enabled = true
                };
                DialogResult = DialogResult.OK;
                Close();
            };

            AcceptButton = btnSave;
            CancelButton = btnCancel;
            Controls.AddRange(new Control[] { lblName, _txtName, lblFreq, _cmbFreq, lblTime, _dtpTime, lblPath, _txtPath, btnBrowse, btnSave, btnCancel });
        }
    }

    public sealed class IocDialog : Form
    {
        private readonly Label _lblCount;
        private readonly ListBox _lstLog;
        private readonly ProgressBar _bar;
        private readonly Button _btnUpdate;
        private readonly Button _btnScan;
        private CancellationTokenSource _cts;

        public IocDialog()
        {
            Text = "OPER - Escáner de Indicadores de Compromiso (STIX2)";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(600, 400);
            BackColor = RetroTheme.WindowBg;
            Font = RetroTheme.BaseFont;

            _lblCount = new Label { Location = new Point(12, 12), AutoSize = true, Font = RetroTheme.BoldFont };
            _btnUpdate = new Button { Text = "Actualizar IOCs", Location = new Point(12, 38), Size = new Size(125, 26) };
            _btnScan = new Button { Text = "Buscar en el equipo", Location = new Point(145, 38), Size = new Size(140, 26) };
            Button btnClose = new Button { Text = "Cerrar", Location = new Point(508, 38), Size = new Size(80, 26) };

            _bar = new ProgressBar { Location = new Point(12, 74), Size = new Size(576, 18) };
            _lstLog = new ListBox { Location = new Point(12, 100), Size = new Size(576, 286), HorizontalScrollbar = true };

            ToolTip tip = new ToolTip { AutoPopDelay = 15000, InitialDelay = 250, ShowAlways = true };
            RetroTheme.SetTip(tip, _btnUpdate, "Descarga listas públicas STIX2 (hashes, IPs y dominios maliciosos) hacia la caché local.");
            RetroTheme.SetTip(tip, _btnScan, "Compara procesos en ejecución, tareas programadas, inicio, caché DNS y conexiones contra los IOCs descargados.");

            RefreshCount();

            _btnUpdate.Click += async delegate { await RunUpdateAsync(); };
            _btnScan.Click += async delegate { await RunSearchAsync(); };
            btnClose.Click += delegate { Close(); };
            FormClosing += delegate { if (_cts != null) _cts.Cancel(); };

            Controls.AddRange(new Control[] { _lblCount, _btnUpdate, _btnScan, btnClose, _bar, _lstLog });
        }

        private void RefreshCount()
        {
            _lblCount.Text = "Indicadores STIX2 locales: " + IocStore.LocalIndicatorCount();
        }

        private void AddLog(string msg)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { BeginInvoke(new Action<string>(AddLog), msg); return; }
            _lstLog.Items.Add(DateTime.Now.ToString("HH:mm:ss") + "  " + msg);
            _lstLog.TopIndex = Math.Max(0, _lstLog.Items.Count - 1);
        }

        private async Task RunUpdateAsync()
        {
            _btnUpdate.Enabled = false;
            _btnScan.Enabled = false;
            _cts = new CancellationTokenSource();
            _bar.Style = ProgressBarStyle.Marquee;
            try
            {
                var prog = new Progress<IocProgress>(p => AddLog(p.Stage));
                int count = await Task.Run(() => IocStore.DownloadAll(prog, _cts.Token, (lvl, m) => AddLog(m)));
                AddLog("Bases descargadas: " + count);
                RefreshCount();
            }
            finally
            {
                _bar.Style = ProgressBarStyle.Blocks;
                _btnUpdate.Enabled = true;
                _btnScan.Enabled = true;
            }
        }

        private async Task RunSearchAsync()
        {
            _btnUpdate.Enabled = false;
            _btnScan.Enabled = false;
            _cts = new CancellationTokenSource();
            _bar.Style = ProgressBarStyle.Marquee;
            try
            {
                var prog = new Progress<IocProgress>(p => AddLog(p.Stage + (string.IsNullOrEmpty(p.CurrentItem) ? "" : " - " + p.CurrentItem)));
                List<IocMatch> matches = await Task.Run(() => IocStore.Search(prog, _cts.Token, (lvl, m) => AddLog(m), null));
                AddLog("Coincidencias encontradas: " + matches.Count);
                foreach (IocMatch m in matches)
                {
                    AddLog("[ALERTA] " + m.Type + " = " + m.Indicator + " en " + m.Location);
                }
            }
            finally
            {
                _bar.Style = ProgressBarStyle.Blocks;
                _btnUpdate.Enabled = true;
                _btnScan.Enabled = true;
            }
        }
    }

    public sealed class FirewallDialogRetro : Form
    {
        private readonly TextBox _txtStatus;

        public FirewallDialogRetro()
        {
            Text = "OPER - Cortafuegos de Windows";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(580, 380);
            BackColor = RetroTheme.WindowBg;
            Font = RetroTheme.BaseFont;

            Button btnActive = new Button { Text = "Modo Activo", Location = new Point(12, 12), Size = new Size(115, 26) };
            Button btnAllow = new Button { Text = "Permitir todo", Location = new Point(135, 12), Size = new Size(115, 26) };
            Button btnBlock = new Button { Text = "Bloquear todo", Location = new Point(258, 12), Size = new Size(115, 26) };
            Button btnRefresh = new Button { Text = "Actualizar estado", Location = new Point(381, 12), Size = new Size(115, 26) };
            Button btnClose = new Button { Text = "Cerrar", Location = new Point(504, 12), Size = new Size(64, 26) };

            _txtStatus = new TextBox
            {
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Both,
                Font = new Font("Consolas", 8.5f),
                BackColor = Color.White,
                BorderStyle = BorderStyle.Fixed3D,
                Location = new Point(12, 48),
                Size = new Size(556, 318)
            };

            btnActive.Click += async delegate { await ApplyModeAsync("active"); };
            btnAllow.Click += async delegate { await ApplyModeAsync("allowall"); };
            btnBlock.Click += async delegate { await ApplyModeAsync("blockall"); };
            btnRefresh.Click += async delegate { await LoadStatusAsync(); };
            btnClose.Click += delegate { Close(); };

            ToolTip tip = new ToolTip { AutoPopDelay = 15000, InitialDelay = 250, ShowAlways = true };
            RetroTheme.SetTip(tip, btnActive, "Modo estándar: activa el firewall bloqueando conexiones entrantes no solicitadas y permitiendo salidas.");
            RetroTheme.SetTip(tip, btnAllow, "Permite tráfico de entrada y salida temporalmente (útil para diagnóstico de red).");
            RetroTheme.SetTip(tip, btnBlock, "Modo aislamiento de emergencia: bloquea todas las conexiones entrantes y salientes.");
            RetroTheme.SetTip(tip, btnRefresh, "Consulta las reglas y perfiles vigentes en Windows Defender Firewall.");

            Controls.AddRange(new Control[] { btnActive, btnAllow, btnBlock, btnRefresh, btnClose, _txtStatus });
            Shown += async delegate { await LoadStatusAsync(); };
        }

        private async Task LoadStatusAsync()
        {
            _txtStatus.Text = "Consultando estado de Windows Firewall...";
            _txtStatus.Text = await Task.Run(() => Firewall.GetStatus());
        }

        private async Task ApplyModeAsync(string mode)
        {
            string err = string.Empty;
            bool ok = await Task.Run(() => Firewall.SetMode(mode, out err));
            if (!ok)
                MessageBox.Show(this, err, "Cortafuegos", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            await LoadStatusAsync();
        }
    }
}
