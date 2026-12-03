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
using OpenPER.Core.Monitor;
using OpenPER.Core.Storage;

namespace OpenPER.UI.Retro
{
    public sealed class MainForm : Form
    {
        private enum NavPage
        {
            MyComputer,
            CriticalAreas,
            UsbDrives,
            Tasks,
            VirusReport,
            Resident,
            Update,
            License,
            Advanced,
            Help
        }

        private sealed class TargetItem
        {
            public string Path;
            public string Caption;
            public string ToolTipText;
            public RetroIconKind IconKind;
            public bool CustomFolder;
        }

        private sealed class BufferedPanel : Panel
        {
            public BufferedPanel()
            {
                DoubleBuffered = true;
                SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
            }
        }

        private sealed class BufferedTableLayoutPanel : TableLayoutPanel
        {
            public BufferedTableLayoutPanel()
            {
                DoubleBuffered = true;
                SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            }
        }

        private sealed class BufferedFlowLayoutPanel : FlowLayoutPanel
        {
            public BufferedFlowLayoutPanel()
            {
                DoubleBuffered = true;
                SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            }

            protected override void OnScroll(ScrollEventArgs se)
            {
                base.OnScroll(se);
                Invalidate();
            }

            protected override void OnMouseWheel(MouseEventArgs e)
            {
                base.OnMouseWheel(e);
                Invalidate();
            }
        }

        private AppSettings _settings;
        private CancellationTokenSource _operationCts;
        private bool _isBusy;
        private bool _suppressOptionSave;
        private NavPage _activePage = NavPage.MyComputer;
        private readonly List<string> _customFolders = new List<string>();
        private readonly List<CheckBox> _tileCheckBoxes = new List<CheckBox>();
        private readonly List<Image> _ownedImages = new List<Image>();

        // Barra superior carmesí
        private Label _lblBannerUpdated;
        private Label _lblBannerEngine;
        private Button _btnQuickUpdate;

        // Navegación lateral izquierda
        private readonly Dictionary<NavPage, Control> _navControls = new Dictionary<NavPage, Control>();

        // Contenedor principal derecho
        private Panel _workspaceHost;
        private readonly Dictionary<NavPage, Panel> _pages = new Dictionary<NavPage, Panel>();

        // Página Explorar (Mi Equipo / Áreas Críticas / Memorias USB)
        private Label _lblExploreHeadline;
        private Label _lblExploreTargetsSummary;
        private FlowLayoutPanel _flowDrives;
        private Button _btnAddFolder;
        private Button _btnSelectAll;
        private Button _btnSelectNone;
        private Button _btnRefreshDrives;
        private CheckBox _chkAutoQuarantine;
        private CheckBox _chkScanAllFiles;
        private CheckBox _chkScanArchives;
        private CheckBox _chkWiseHeuristics;
        private CheckBox _chkDetectPua;
        private Button _btnScanNow;
        private Button _btnStopScan;
        private ProgressBar _progressScan;
        private Label _lblCountScanned;
        private Label _lblCountInfected;
        private Label _lblCountQuarantine;
        private Label _lblCountErrors;
        private Label _lblCountDuration;
        private Label _lblScanStatus;

        // Página Reporte de Virus
        private DataGridView _gridThreats;
        private ListBox _lstScanLog;
        private Label _lblReportSummary;

        // Página Tareas
        private DataGridView _gridTasks;

        // Página Protección Residente (Vacuna & Cuarentena)
        private Label _lblResidentState;
        private Label _lblResidentDetail;
        private Button _btnSvcInstall;
        private Button _btnSvcStart;
        private Button _btnSvcStop;
        private Button _btnSvcUninstall;
        private DataGridView _gridQuarantine;

        // Página Actualización
        private Label _lblUpdateEngine;
        private Label _lblUpdateSignatures;
        private Label _lblUpdateLastRun;
        private Button _btnUpdateRun;
        private Button _btnUpdateInstallClam;
        private ProgressBar _progressUpdate;
        private ListBox _lstUpdateLog;

        // Cache de estado del motor para popups instantáneos
        private EngineInfo _cachedEngine;
        private SignatureInfo _cachedSignatures;

        // Página Avanzado
        private NumericUpDown _numMaxMb;
        private Label _lblMonitoredPaths;
        private Label _lblDefenderStatus;

        // Barra de estado inferior
        private ToolStripStatusLabel _statusEngine;
        private ToolStripStatusLabel _statusSigs;
        private ToolStripStatusLabel _statusService;
        private ToolStripStatusLabel _statusDataDir;
        private readonly ToolTip _tip = new ToolTip();

        public MainForm()
        {
            _settings = AppSettings.Load();
            Text = "OPER Antivirus - Administrador de Componentes";
            AutoScaleMode = AutoScaleMode.Font;
            Font = RetroTheme.BaseFont;
            BackColor = RetroTheme.WindowBg;
            MinimumSize = new Size(880, 620);
            Size = new Size(960, 660);
            StartPosition = FormStartPosition.CenterScreen;
            try { Icon = RetroArt.LoadWindowIcon() ?? Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            _tip.AutoPopDelay = 15000;
            _tip.InitialDelay = 250;
            _tip.ReshowDelay = 150;
            _tip.ShowAlways = true;

            BuildLayout();
            BindSettingsToUi();
            SwitchPage(NavPage.MyComputer);
            LoadDrivesForCurrentView();
            LoadTasksGrid();
            LoadQuarantineGrid();

            Shown += async delegate
            {
                await RefreshEnvironmentStatusAsync();
                try { Defender.RecoverIfNeeded((lvl, msg) => AppendLog(msg)); } catch { }
            };

            FormClosing += delegate(object sender, FormClosingEventArgs e)
            {
                if (_isBusy && _operationCts != null)
                {
                    DialogResult r = MessageBox.Show(this,
                        "Hay un análisis o actualización en curso. ¿Deseas cancelarlo y salir?",
                        "OPER Antivirus", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                    if (r != DialogResult.Yes)
                    {
                        e.Cancel = true;
                        return;
                    }
                    _operationCts.Cancel();
                }
                DisposeOwnedImages();
            };
        }

        private void BuildLayout()
        {
            Control topBanner = BuildCrimsonBanner();
            StatusStrip statusBar = BuildStatusStrip();

            TableLayoutPanel body = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 2,
                RowCount = 1,
                BackColor = RetroTheme.WindowBg,
                Padding = new Padding(8, 8, 8, 6)
            };
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 234));
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            body.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            Panel sidebar = BuildSidebar();
            Panel workspaceFrame = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.White,
                Padding = new Padding(1),
                Margin = new Padding(8, 0, 0, 0)
            };
            workspaceFrame.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(RetroTheme.SidebarBorder))
                    e.Graphics.DrawRectangle(p, 0, 0, workspaceFrame.Width - 1, workspaceFrame.Height - 1);
            };

            _workspaceHost = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.White,
                Padding = new Padding(14, 12, 14, 10)
            };
            workspaceFrame.Controls.Add(_workspaceHost);

            Panel explorePage = BuildExplorePage();
            Panel tasksPage = BuildTasksPage();
            Panel reportPage = BuildVirusReportPage();
            Panel residentPage = BuildResidentPage();
            Panel updatePage = BuildUpdatePage();
            Panel licensePage = BuildLicensePage();
            Panel advancedPage = BuildAdvancedPage();
            Panel helpPage = BuildHelpPage();

            _pages[NavPage.MyComputer] = explorePage;
            _pages[NavPage.CriticalAreas] = explorePage;
            _pages[NavPage.UsbDrives] = explorePage;
            _pages[NavPage.Tasks] = tasksPage;
            _pages[NavPage.VirusReport] = reportPage;
            _pages[NavPage.Resident] = residentPage;
            _pages[NavPage.Update] = updatePage;
            _pages[NavPage.License] = licensePage;
            _pages[NavPage.Advanced] = advancedPage;
            _pages[NavPage.Help] = helpPage;

            _workspaceHost.Controls.Add(explorePage);
            _workspaceHost.Controls.Add(tasksPage);
            _workspaceHost.Controls.Add(reportPage);
            _workspaceHost.Controls.Add(residentPage);
            _workspaceHost.Controls.Add(updatePage);
            _workspaceHost.Controls.Add(licensePage);
            _workspaceHost.Controls.Add(advancedPage);
            _workspaceHost.Controls.Add(helpPage);

            body.Controls.Add(sidebar, 0, 0);
            body.Controls.Add(workspaceFrame, 1, 0);

            Controls.Add(body);
            Controls.Add(topBanner);
            Controls.Add(statusBar);
        }

        private Control BuildCrimsonBanner()
        {
            BufferedTableLayoutPanel banner = new BufferedTableLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                ColumnCount = 2,
                RowCount = 1,
                Padding = new Padding(12, 8, 12, 10),
                Margin = new Padding(0)
            };
            banner.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            banner.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            banner.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            banner.Paint += delegate(object s, PaintEventArgs e)
            {
                Rectangle rect = banner.ClientRectangle;
                if (rect.Width <= 0 || rect.Height <= 0) return;
                using (LinearGradientBrush grad = new LinearGradientBrush(
                    rect, RetroTheme.HeaderCrimsonDark, RetroTheme.HeaderCrimsonLight, LinearGradientMode.Vertical))
                {
                    ColorBlend cb = new ColorBlend(3);
                    cb.Colors = new[]
                    {
                        Color.FromArgb(148, 8, 8),
                        Color.FromArgb(178, 16, 16),
                        Color.FromArgb(112, 0, 0)
                    };
                    cb.Positions = new[] { 0f, 0.45f, 1f };
                    grad.InterpolationColors = cb;
                    e.Graphics.FillRectangle(grad, rect);
                }
                using (Pen gloss = new Pen(Color.FromArgb(70, 255, 255, 255)))
                    e.Graphics.DrawLine(gloss, 0, 1, rect.Width, 1);
                using (Pen whiteLine = new Pen(Color.FromArgb(230, 230, 235), 2f))
                    e.Graphics.DrawLine(whiteLine, 0, rect.Height - 2, rect.Width, rect.Height - 2);
            };

            FlowLayoutPanel leftStack = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.Transparent,
                Margin = new Padding(0),
                Padding = new Padding(0)
            };

            FlowLayoutPanel titleRow = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.Transparent,
                Margin = new Padding(0, 0, 0, 2),
                Padding = new Padding(0)
            };

            Label lblBrand = new Label
            {
                Text = "OPER ANTIVIRUS®",
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                Font = new Font("Trebuchet MS", 18f, FontStyle.Bold),
                AutoSize = true,
                Margin = new Padding(0)
            };
            Label lblEdition = new Label
            {
                Text = "TOTAL SECURITY",
                ForeColor = Color.FromArgb(255, 240, 225),
                BackColor = Color.Transparent,
                Font = new Font("Trebuchet MS", 10f, FontStyle.Bold),
                AutoSize = true,
                Margin = new Padding(10, 9, 0, 0)
            };
            titleRow.Controls.Add(lblBrand);
            titleRow.Controls.Add(lblEdition);

            Label lblOrg = new Label
            {
                Text = "OPEN PROJECT - HOMENAJE A PER Antivirus",
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                Font = new Font("Tahoma", 8.25f, FontStyle.Bold),
                AutoSize = true,
                Margin = new Padding(2, 2, 0, 2)
            };
            _lblBannerUpdated = new Label
            {
                Text = "Actualizado al: comprobando firmas...",
                ForeColor = Color.FromArgb(255, 232, 232),
                BackColor = Color.Transparent,
                Font = RetroTheme.BaseFont,
                AutoSize = true,
                Margin = new Padding(2, 1, 0, 0)
            };
            leftStack.Controls.AddRange(new Control[] { titleRow, lblOrg, _lblBannerUpdated });

            FlowLayoutPanel rightStack = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                BackColor = Color.Transparent,
                Margin = new Padding(12, 4, 0, 0),
                Padding = new Padding(0)
            };

            _lblBannerEngine = new Label
            {
                Text = "Motor ClamAV",
                ForeColor = Color.FromArgb(255, 235, 235),
                BackColor = Color.Transparent,
                Font = RetroTheme.BoldFont,
                AutoSize = true,
                Anchor = AnchorStyles.Right,
                Margin = new Padding(0, 0, 0, 6)
            };
            _btnQuickUpdate = new Button
            {
                Text = "Actualizar firmas",
                AutoSize = true,
                Padding = new Padding(10, 3, 10, 3),
                FlatStyle = FlatStyle.Standard,
                BackColor = RetroTheme.ClassicGray,
                UseVisualStyleBackColor = true,
                Anchor = AnchorStyles.Right,
                Margin = new Padding(0)
            };
            _btnQuickUpdate.Click += async delegate
            {
                SwitchPage(NavPage.Update);
                await RunUpdateAsync();
            };
            rightStack.Controls.Add(_lblBannerEngine);
            rightStack.Controls.Add(_btnQuickUpdate);

            banner.Controls.Add(leftStack, 0, 0);
            banner.Controls.Add(rightStack, 1, 0);
            return banner;
        }

        private Panel BuildSidebar()
        {
            Panel sidebar = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = RetroTheme.WindowBg,
                Margin = new Padding(0)
            };

            FlowLayoutPanel stack = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoScroll = true,
                Margin = new Padding(0),
                Padding = new Padding(0)
            };

            // Tarjeta 1: Explorar
            Panel cardExplore = CreateSidebarCard(222, 134);
            Panel hdrExplore = CreateCrimsonBar("Explorar", 25, null, null);
            hdrExplore.Dock = DockStyle.Top;

            Panel exploreBody = new Panel { Dock = DockStyle.Fill, BackColor = Color.White, Padding = new Padding(8, 6, 8, 6) };
            Bitmap pcBmp = RetroArt.CreateDriveBitmap(RetroIconKind.Workstation, 46);
            _ownedImages.Add(pcBmp);
            PictureBox picPc = new PictureBox
            {
                Image = pcBmp,
                SizeMode = PictureBoxSizeMode.CenterImage,
                Location = new Point(10, 16),
                Size = new Size(54, 54)
            };
            LinkLabel lnkMyComputer = CreateNavLink("Mi Equipo", NavPage.MyComputer, new Point(78, 8));
            LinkLabel lnkCritical = CreateNavLink("Áreas Críticas", NavPage.CriticalAreas, new Point(78, 32));
            LinkLabel lnkUsb = CreateNavLink("Memorias USB", NavPage.UsbDrives, new Point(78, 56));
            LinkLabel lnkTasks = CreateNavLink("Tareas", NavPage.Tasks, new Point(78, 80));
            exploreBody.Controls.AddRange(new Control[] { picPc, lnkMyComputer, lnkCritical, lnkUsb, lnkTasks });
            cardExplore.Controls.Add(exploreBody);
            cardExplore.Controls.Add(hdrExplore);

            // Tarjeta 2: Reportes
            Panel cardReports = CreateSidebarCard(222, 58);
            Panel hdrReports = CreateCrimsonBar("Reportes", 25, null, null);
            hdrReports.Dock = DockStyle.Top;
            Panel reportsBody = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            LinkLabel lnkReport = CreateNavLink("Reporte de Virus", NavPage.VirusReport, new Point(22, 8));
            reportsBody.Controls.Add(lnkReport);
            cardReports.Controls.Add(reportsBody);
            cardReports.Controls.Add(hdrReports);

            // Barras carmesí individuales (como en el panel izquierdo original de PER 2011)
            Panel btnResident = CreateSidebarActionBar("Protección Residente", NavPage.Resident, null,
                "Administra la Vacuna en tiempo real (servicio OpenPERResident) y la Cuarentena cifrada.");
            Panel btnUpdate = CreateSidebarActionBar("Actualización", NavPage.Update, null,
                "Descarga bases de firmas ClamAV (freshclam) e instala o verifica el motor.");
            Panel btnLicense = CreateSidebarActionBar("Licencia", NavPage.License, null,
                "Consulta los términos legales, CC BY-SA 4.0, GPLv2 y el aviso de homenaje.");
            Panel btnAdvanced = CreateSidebarActionBar("Avanzado", NavPage.Advanced, null,
                "Herramientas avanzadas: escáner IOC (STIX2), Cortafuegos, Defender y límites de análisis.");

            Bitmap helpBmp = RetroArt.CreateDriveBitmap(RetroIconKind.HelpBadge, 17);
            _ownedImages.Add(helpBmp);
            Panel btnHelp = CreateSidebarActionBar("Ayuda", NavPage.Help, helpBmp,
                "Guía rápida de uso de OpenPER Antivirus (OPER): exploración, opciones y protección residente.");

            Panel btnAbout = CreateSidebarPopupBar("Acerca de", null, ShowAboutPopup,
                "Abre la ventana Acerca de OpenPER Antivirus (OPER): versión, fecha de firmas e información del proyecto.");

            RetroTheme.SetTip(_tip, lnkMyComputer, "Explora discos locales, CD/DVD y carpetas personalizadas.");
            RetroTheme.SetTip(_tip, lnkCritical, "Analiza carpetas de mayor riesgo: Descargas, Escritorio, Documentos y Temp.");
            RetroTheme.SetTip(_tip, lnkUsb, "Muestra únicamente memorias USB y unidades extraíbles conectadas.");
            RetroTheme.SetTip(_tip, lnkTasks, "Programa y ejecuta análisis automáticos sobre carpetas o unidades.");
            RetroTheme.SetTip(_tip, lnkReport, "Revisa el historial de amenazas detectadas, registros y exportación a .txt.");

            stack.Controls.Add(cardExplore);
            stack.Controls.Add(cardReports);
            stack.Controls.Add(btnResident);
            stack.Controls.Add(btnUpdate);
            stack.Controls.Add(btnLicense);
            stack.Controls.Add(btnAdvanced);
            stack.Controls.Add(btnHelp);
            stack.Controls.Add(btnAbout);

            sidebar.Controls.Add(stack);
            return sidebar;
        }

        private static Panel CreateSidebarCard(int width, int height)
        {
            Panel card = new Panel
            {
                Width = width,
                Height = height,
                BackColor = Color.White,
                Padding = new Padding(1),
                Margin = new Padding(0, 0, 0, 6)
            };
            card.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(RetroTheme.SidebarBorder))
                    e.Graphics.DrawRectangle(p, 0, 0, card.Width - 1, card.Height - 1);
            };
            return card;
        }

        private Panel CreateSidebarActionBar(string text, NavPage page, Image leftIcon, string tooltip)
        {
            return CreateSidebarBarCore(text, leftIcon, delegate { SwitchPage(page); }, tooltip, page);
        }

        private Panel CreateSidebarPopupBar(string text, Image leftIcon, Action onClick, string tooltip)
        {
            return CreateSidebarBarCore(text, leftIcon, onClick, tooltip, null);
        }

        private Panel CreateSidebarBarCore(string text, Image leftIcon, Action onClick, string tooltip, NavPage? trackPage)
        {
            Panel wrap = new Panel
            {
                Width = 222,
                Height = 29,
                Padding = new Padding(1),
                BackColor = RetroTheme.SidebarBorder,
                Margin = new Padding(0, 0, 0, 5),
                Cursor = Cursors.Hand
            };
            Panel bar = CreateCrimsonBar(text, 27, leftIcon, onClick, tooltip, _tip);
            bar.Dock = DockStyle.Fill;
            wrap.Controls.Add(bar);
            if (trackPage.HasValue) _navControls[trackPage.Value] = bar;
            return wrap;
        }

        private static Panel CreateCrimsonBar(string text, int height, Image icon, Action onClick, string tooltip = null, ToolTip tip = null)
        {
            BufferedPanel bar = new BufferedPanel
            {
                Height = height,
                Cursor = onClick != null ? Cursors.Hand : Cursors.Default
            };
            bar.Paint += delegate(object s, PaintEventArgs e)
            {
                Rectangle r = bar.ClientRectangle;
                using (LinearGradientBrush grad = new LinearGradientBrush(
                    r, RetroTheme.HeaderCrimsonLight, RetroTheme.HeaderCrimsonDark, LinearGradientMode.Vertical))
                {
                    e.Graphics.FillRectangle(grad, r);
                }
                using (Pen topHl = new Pen(Color.FromArgb(65, 255, 255, 255)))
                    e.Graphics.DrawLine(topHl, 0, 0, r.Width, 0);
            };

            int textLeft = 10;
            if (icon != null)
            {
                PictureBox pic = new PictureBox
                {
                    Image = icon,
                    SizeMode = PictureBoxSizeMode.CenterImage,
                    Size = new Size(22, height),
                    Location = new Point(6, 0),
                    BackColor = Color.Transparent,
                    Cursor = bar.Cursor
                };
                if (onClick != null) pic.Click += delegate { onClick(); };
                if (tip != null && !string.IsNullOrEmpty(tooltip)) RetroTheme.SetTip(tip, pic, tooltip);
                bar.Controls.Add(pic);
                textLeft = 30;
            }

            Label lbl = new Label
            {
                Text = text,
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                Font = RetroTheme.SectionFont,
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(textLeft, 0, 6, 0),
                Cursor = bar.Cursor
            };
            if (onClick != null)
            {
                bar.Click += delegate { onClick(); };
                lbl.Click += delegate { onClick(); };
            }
            if (tip != null && !string.IsNullOrEmpty(tooltip))
            {
                RetroTheme.SetTip(tip, bar, tooltip);
                RetroTheme.SetTip(tip, lbl, tooltip);
            }
            bar.Controls.Add(lbl);
            return bar;
        }

        private LinkLabel CreateNavLink(string text, NavPage page, Point location)
        {
            LinkLabel lnk = new LinkLabel
            {
                Text = text,
                AutoSize = true,
                Location = location,
                LinkColor = Color.FromArgb(45, 45, 50),
                ActiveLinkColor = RetroTheme.ActiveLinkRed,
                VisitedLinkColor = Color.FromArgb(45, 45, 50),
                LinkBehavior = LinkBehavior.HoverUnderline,
                Font = RetroTheme.BaseFont
            };
            lnk.Click += delegate { SwitchPage(page); };
            _navControls[page] = lnk;
            return lnk;
        }

        private Panel BuildExplorePage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };

            // Cabecera superior responsiva de la vista
            FlowLayoutPanel topPanel = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.White,
                Padding = new Padding(0, 0, 0, 4)
            };
            _lblExploreHeadline = new Label
            {
                Text = "Seleccione las unidades a explorar con OPER Antivirus",
                Font = RetroTheme.WorkspaceTitleFont,
                ForeColor = Color.FromArgb(55, 55, 60),
                AutoSize = true,
                Margin = new Padding(0, 0, 0, 4)
            };
            Panel divider = new Panel
            {
                Height = 1,
                Width = 600,
                BackColor = Color.FromArgb(206, 206, 212),
                Margin = new Padding(0, 0, 0, 6)
            };

            _lblExploreTargetsSummary = new Label
            {
                Text = "Unidades a Explorar: (ninguna seleccionada)",
                Font = RetroTheme.BaseFont,
                ForeColor = Color.FromArgb(70, 70, 75),
                AutoEllipsis = true,
                Width = 600,
                Height = 20,
                TextAlign = ContentAlignment.MiddleLeft,
                Margin = new Padding(0, 0, 0, 4)
            };

            FlowLayoutPanel actionLinks = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.White,
                Margin = new Padding(0, 0, 0, 4)
            };
            _btnAddFolder = new Button { Text = "+ Carpeta...", AutoSize = true, Padding = new Padding(6, 2, 6, 2), Margin = new Padding(0, 0, 4, 0) };
            _btnSelectAll = new Button { Text = "Todas", AutoSize = true, Padding = new Padding(6, 2, 6, 2), Margin = new Padding(0, 0, 4, 0) };
            _btnSelectNone = new Button { Text = "Ninguna", AutoSize = true, Padding = new Padding(6, 2, 6, 2), Margin = new Padding(0, 0, 4, 0) };
            _btnRefreshDrives = new Button { Text = "Refrescar", AutoSize = true, Padding = new Padding(6, 2, 6, 2), Margin = new Padding(0) };

            RetroTheme.SetTip(_tip, _btnAddFolder, "Agrega una carpeta específica a la rejilla para incluirla en la exploración.");
            RetroTheme.SetTip(_tip, _btnSelectAll, "Marca todas las unidades y carpetas visibles.");
            RetroTheme.SetTip(_tip, _btnSelectNone, "Desmarca todas las unidades y carpetas seleccionadas.");
            RetroTheme.SetTip(_tip, _btnRefreshDrives, "Vuelve a detectar discos locales, memorias USB y lectores conectados.");

            _btnAddFolder.Click += delegate { AddCustomFolder(); };
            _btnSelectAll.Click += delegate { SetAllTilesChecked(true); };
            _btnSelectNone.Click += delegate { SetAllTilesChecked(false); };
            _btnRefreshDrives.Click += delegate { LoadDrivesForCurrentView(); };

            actionLinks.Controls.AddRange(new Control[] { _btnAddFolder, _btnSelectAll, _btnSelectNone, _btnRefreshDrives });

            topPanel.SizeChanged += delegate
            {
                int w = Math.Max(200, topPanel.ClientSize.Width);
                divider.Width = w;
                _lblExploreTargetsSummary.Width = w;
            };
            topPanel.Controls.AddRange(new Control[] { _lblExploreHeadline, divider, _lblExploreTargetsSummary, actionLinks });

            // Panel inferior autoajustable: opciones a la izquierda, botones a la derecha + progreso abajo
            BufferedPanel bottomArea = new BufferedPanel
            {
                Dock = DockStyle.Bottom,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.White
            };

            BufferedTableLayoutPanel bottomOptionsRow = new BufferedTableLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                ColumnCount = 2,
                RowCount = 1,
                BackColor = Color.White,
                Padding = new Padding(0, 6, 0, 8)
            };
            bottomOptionsRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            bottomOptionsRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomOptionsRow.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            GroupBox grpOptions = new GroupBox
            {
                Text = "Opciones de exploración",
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Padding = new Padding(10, 8, 16, 10),
                BackColor = Color.Transparent,
                Font = RetroTheme.BaseFont,
                Margin = new Padding(0, 0, 12, 0)
            };
            FlowLayoutPanel optFlow = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.Transparent,
                Dock = DockStyle.Fill
            };
            _chkAutoQuarantine = CreateOptionCheck("Eliminar Virus automáticamente (mover a cuarentena)");
            _chkScanAllFiles = CreateOptionCheck("Explorar todos los archivos");
            _chkScanArchives = CreateOptionCheck("Explorar en archivos comprimidos");
            _chkWiseHeuristics = CreateOptionCheck("Utilizar tecnología Wise Heuristics®");
            _chkDetectPua = CreateOptionCheck("Eliminar Spyware && Adware (PUA)");

            RetroTheme.SetTip(_tip, _chkAutoQuarantine, "Aísla automáticamente los archivos infectados en la cuarentena cifrada AES-256 + DPAPI.");
            RetroTheme.SetTip(_tip, _chkScanAllFiles, "Explora cualquier tipo de archivo. Si se desmarca, omite texto plano y multimedia para acelerar.");
            RetroTheme.SetTip(_tip, _chkScanArchives, "Analiza contenido dentro de ZIP, RAR, 7z y comprimidos (--scan-archive=yes).");
            RetroTheme.SetTip(_tip, _chkWiseHeuristics, "Activa detección heurística de ClamAV (--heuristic-alerts=yes).");
            RetroTheme.SetTip(_tip, _chkDetectPua, "Detecta aplicaciones potencialmente no deseadas / adware (--detect-pua=yes).");

            optFlow.Controls.AddRange(new Control[]
            {
                _chkAutoQuarantine, _chkScanAllFiles, _chkScanArchives, _chkWiseHeuristics, _chkDetectPua
            });
            grpOptions.Controls.Add(optFlow);

            FlowLayoutPanel scanBtnFlow = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                BackColor = Color.Transparent,
                Margin = new Padding(0, 0, 2, 2)
            };
            _btnScanNow = new Button
            {
                Text = "Explorar Ahora",
                AutoSize = true,
                MinimumSize = new Size(146, 36),
                Padding = new Padding(12, 6, 12, 6),
                Font = RetroTheme.BoldFont,
                FlatStyle = FlatStyle.Standard,
                UseVisualStyleBackColor = true,
                Margin = new Padding(8, 0, 0, 0)
            };
            _btnStopScan = new Button
            {
                Text = "Detener",
                AutoSize = true,
                MinimumSize = new Size(92, 36),
                Padding = new Padding(10, 6, 10, 6),
                FlatStyle = FlatStyle.Standard,
                UseVisualStyleBackColor = true,
                Enabled = false,
                Margin = new Padding(0)
            };
            _btnScanNow.Click += async delegate { await RunDirectScanAsync(); };
            _btnStopScan.Click += delegate { CancelCurrentOperation(); };
            scanBtnFlow.Controls.Add(_btnStopScan);
            scanBtnFlow.Controls.Add(_btnScanNow);

            bottomOptionsRow.Controls.Add(grpOptions, 0, 0);
            bottomOptionsRow.Controls.Add(scanBtnFlow, 1, 0);

            Panel scanStrip = new Panel
            {
                Dock = DockStyle.Bottom,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = RetroTheme.PanelLight,
                Padding = new Padding(8, 6, 8, 6)
            };
            scanStrip.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(RetroTheme.SidebarBorder))
                    e.Graphics.DrawLine(p, 0, 0, scanStrip.Width, 0);
            };
            _progressScan = new ProgressBar
            {
                Dock = DockStyle.Top,
                Height = 14,
                Minimum = 0,
                Maximum = 100
            };

            FlowLayoutPanel countersRow = new FlowLayoutPanel
            {
                Dock = DockStyle.Bottom,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = true,
                Padding = new Padding(0, 5, 0, 0)
            };
            _lblCountScanned = new Label { Text = "Ítems: 0", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 12, 0) };
            _lblCountInfected = new Label { Text = "Infectados: 0", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 12, 0) };
            _lblCountQuarantine = new Label { Text = "Cuarentena: 0", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 12, 0) };
            _lblCountErrors = new Label { Text = "Errores: 0", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 12, 0) };
            _lblCountDuration = new Label { Text = "Duración: 0.0 s", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 12, 0) };
            _lblScanStatus = new Label
            {
                Text = "Listo para explorar.",
                AutoSize = true,
                ForeColor = Color.FromArgb(65, 65, 75),
                Margin = new Padding(4, 2, 0, 0)
            };
            countersRow.Controls.AddRange(new Control[]
            {
                _lblCountScanned, _lblCountInfected, _lblCountQuarantine, _lblCountErrors, _lblCountDuration, _lblScanStatus
            });
            scanStrip.Controls.Add(countersRow);
            scanStrip.Controls.Add(_progressScan);

            bottomArea.Controls.Add(bottomOptionsRow);
            bottomArea.Controls.Add(scanStrip);

            // Rejilla de unidades en el centro (con pintura de fondo blanca)
            _flowDrives = new BufferedFlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.White,
                AutoScroll = true,
                Padding = new Padding(4, 8, 4, 8)
            };

            _flowDrives.Paint += delegate(object s, PaintEventArgs e)
            {
                RectangleF rect = ComputeExploreWatermarkRect(page.ClientSize.Width, _flowDrives.Height, bottomOptionsRow.Height);
                if (rect.IsEmpty) return;
                // _flowDrives está inmediatamente encima de bottomOptionsRow; desplazamos Y hacia abajo para alinear la mitad superior
                rect.Y += _flowDrives.Height;
                RetroArt.DrawLookAndFeelWatermark(e.Graphics, rect);
            };
            bottomOptionsRow.Paint += delegate(object s, PaintEventArgs e)
            {
                RectangleF rect = ComputeExploreWatermarkRect(page.ClientSize.Width, _flowDrives.Height, bottomOptionsRow.Height);
                if (rect.IsEmpty) return;
                RetroArt.DrawLookAndFeelWatermark(e.Graphics, rect);
            };
            page.SizeChanged += delegate
            {
                _flowDrives.Invalidate();
                bottomOptionsRow.Invalidate();
            };

            page.Controls.Add(_flowDrives);
            page.Controls.Add(bottomArea);
            page.Controls.Add(topPanel);
            return page;
        }

        private static RectangleF ComputeExploreWatermarkRect(int areaWidth, int flowHeight, int optionsHeight)
        {
            Bitmap bmp = RetroArt.GetLookAndFeelBitmap();
            if (bmp == null) return RectangleF.Empty;

            int totalHeight = Math.Max(0, flowHeight) + Math.Max(0, optionsHeight);
            if (areaWidth < 160 || totalHeight < 120) return RectangleF.Empty;

            float aspect = (float)bmp.Width / bmp.Height;
            float drawH = Math.Min(330f, Math.Max(140f, totalHeight * 0.88f));
            float drawW = drawH * aspect;
            float maxW = areaWidth * 0.42f;
            if (drawW > maxW)
            {
                drawW = maxW;
                drawH = drawW / aspect;
            }

            float x = areaWidth - drawW - 8f;
            float yInBottom = optionsHeight - drawH - 2f;
            return new RectangleF(x, yInBottom, drawW, drawH);
        }

        private CheckBox CreateOptionCheck(string text)
        {
            CheckBox chk = new CheckBox
            {
                Text = text,
                AutoSize = true,
                Margin = new Padding(0, 2, 0, 2),
                BackColor = Color.Transparent
            };
            chk.CheckedChanged += delegate { SaveScanOptions(); };
            return chk;
        }

        private Panel BuildTasksPage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            Label head = CreateSectionHeading("Tareas programadas de análisis");

            FlowLayoutPanel bar = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                Height = 36,
                FlowDirection = FlowDirection.LeftToRight,
                Padding = new Padding(0, 4, 0, 4)
            };
            Button btnNew = new Button { Text = "Nueva tarea...", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
            Button btnRun = new Button { Text = "Ejecutar ahora", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
            Button btnDelete = new Button { Text = "Eliminar", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
            bar.Controls.AddRange(new Control[] { btnNew, btnRun, btnDelete });

            _gridTasks = CreateStandardGrid();
            _gridTasks.Columns.Add("Name", "Nombre");
            _gridTasks.Columns.Add("Frequency", "Frecuencia");
            _gridTasks.Columns.Add("RunTime", "Hora");
            _gridTasks.Columns.Add("Targets", "Rutas objetivo");
            _gridTasks.Columns.Add("LastRun", "Última ejecución");
            _gridTasks.Columns.Add("LastResult", "Estado");

            btnNew.Click += delegate
            {
                string defPath = @"C:\";
                List<string> selected = GetSelectedTargets();
                if (selected.Count > 0) defPath = selected[0];
                using (NewTaskDialog dlg = new NewTaskDialog(defPath))
                {
                    if (dlg.ShowDialog(this) == DialogResult.OK && dlg.ResultTask != null)
                    {
                        List<ScheduledScanTask> tasks = ScheduledTaskStore.Load();
                        tasks.Add(dlg.ResultTask);
                        ScheduledTaskStore.Save(tasks);
                        LoadTasksGrid();
                    }
                }
            };
            btnRun.Click += async delegate { await RunSelectedTaskAsync(); };
            btnDelete.Click += delegate
            {
                if (_gridTasks.SelectedRows.Count == 0) return;
                ScheduledScanTask task = _gridTasks.SelectedRows[0].Tag as ScheduledScanTask;
                if (task == null) return;
                List<ScheduledScanTask> tasks = ScheduledTaskStore.Load();
                tasks.RemoveAll(t => t.Id == task.Id);
                ScheduledTaskStore.Save(tasks);
                LoadTasksGrid();
            };

            page.Controls.Add(_gridTasks);
            page.Controls.Add(bar);
            page.Controls.Add(head);
            return page;
        }

        private Panel BuildVirusReportPage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            Label head = CreateSectionHeading("Reporte de Virus y registro de exploración");

            FlowLayoutPanel bar = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                Height = 36,
                FlowDirection = FlowDirection.LeftToRight,
                Padding = new Padding(0, 4, 0, 4)
            };
            Button btnExport = new Button { Text = "Exportar reporte (.txt)...", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
            Button btnOpenLogs = new Button { Text = "Abrir carpeta de logs", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
            Button btnClear = new Button { Text = "Limpiar vista", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
            _lblReportSummary = new Label { Text = "Sin análisis recientes.", AutoSize = true, Margin = new Padding(12, 7, 0, 0), Font = RetroTheme.BoldFont };
            bar.Controls.AddRange(new Control[] { btnExport, btnOpenLogs, btnClear, _lblReportSummary });

            SplitContainer split = new SplitContainer
            {
                Dock = DockStyle.Fill,
                Orientation = Orientation.Horizontal,
                SplitterDistance = 175
            };
            _gridThreats = CreateStandardGrid();
            _gridThreats.Columns.Add("Time", "Fecha/Hora");
            _gridThreats.Columns.Add("Signature", "Amenaza detectada");
            _gridThreats.Columns.Add("Path", "Archivo afectado");
            _gridThreats.Columns.Add("Action", "Acción");

            _lstScanLog = new ListBox
            {
                Dock = DockStyle.Fill,
                Font = new Font("Consolas", 8.5f),
                HorizontalScrollbar = true,
                BorderStyle = BorderStyle.Fixed3D
            };

            split.Panel1.Controls.Add(_gridThreats);
            split.Panel2.Controls.Add(_lstScanLog);

            btnClear.Click += delegate { _lstScanLog.Items.Clear(); };
            btnOpenLogs.Click += delegate
            {
                try { Process.Start("explorer.exe", AppPaths.LogsDir); } catch { }
            };
            btnExport.Click += delegate { ExportReportText(); };

            page.Controls.Add(split);
            page.Controls.Add(bar);
            page.Controls.Add(head);
            return page;
        }

        private Panel BuildResidentPage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            Label head = CreateSectionHeading("Protección Residente (Vacuna) y Cuarentena Cifrada");

            Panel svcBox = new Panel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = RetroTheme.PanelLight,
                Padding = new Padding(12, 10, 12, 12),
                Margin = new Padding(0, 0, 0, 8)
            };
            svcBox.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(RetroTheme.SidebarBorder))
                    e.Graphics.DrawRectangle(p, 0, 0, svcBox.Width - 1, svcBox.Height - 1);
            };

            FlowLayoutPanel svcStack = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink
            };

            _lblResidentState = new Label
            {
                Text = "Estado de la Vacuna: consultando...",
                Font = new Font("Tahoma", 9.5f, FontStyle.Bold),
                Margin = new Padding(0, 0, 0, 4),
                AutoSize = true
            };
            _lblResidentDetail = new Label
            {
                Text = "Servicio Windows + clamd en segundo plano para vigilancia en tiempo real.",
                Margin = new Padding(0, 0, 0, 8),
                AutoSize = true
            };
            FlowLayoutPanel svcBtns = new FlowLayoutPanel
            {
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = true,
                Margin = new Padding(0)
            };
            _btnSvcInstall = new Button { Text = "Instalar servicio", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 4) };
            _btnSvcStart = new Button { Text = "Iniciar Vacuna", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 4) };
            _btnSvcStop = new Button { Text = "Detener Vacuna", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 4) };
            _btnSvcUninstall = new Button { Text = "Desinstalar", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 4) };
            Button btnSvcRefresh = new Button { Text = "Actualizar estado", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 0, 4) };

            _btnSvcInstall.Click += async delegate { await ManageServiceAsync("install"); };
            _btnSvcStart.Click += async delegate { await ManageServiceAsync("start"); };
            _btnSvcStop.Click += async delegate { await ManageServiceAsync("stop"); };
            _btnSvcUninstall.Click += async delegate { await ManageServiceAsync("uninstall"); };
            btnSvcRefresh.Click += async delegate { await RefreshEnvironmentStatusAsync(); };

            RetroTheme.SetTip(_tip, _btnSvcInstall, "Registra el servicio Windows OpenPERResident para protección residente en segundo plano.");
            RetroTheme.SetTip(_tip, _btnSvcStart, "Inicia clamd (TCP 3310) y el monitor de archivos/USB en tiempo real.");
            RetroTheme.SetTip(_tip, _btnSvcStop, "Detiene la vigilancia residente y el demonio clamd; restaura Windows Defender si aplica.");
            RetroTheme.SetTip(_tip, _btnSvcUninstall, "Elimina el servicio Windows OpenPERResident del sistema.");
            RetroTheme.SetTip(_tip, btnSvcRefresh, "Consulta de nuevo el estado actual del servicio OpenPERResident.");

            svcBtns.Controls.AddRange(new Control[] { _btnSvcInstall, _btnSvcStart, _btnSvcStop, _btnSvcUninstall, btnSvcRefresh });
            svcStack.Controls.AddRange(new Control[] { _lblResidentState, _lblResidentDetail, svcBtns });
            svcBox.Controls.Add(svcStack);

            FlowLayoutPanel qBar = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = new Padding(0, 8, 0, 6)
            };
            Label lblQTitle = new Label { Text = "Archivos en Cuarentena (AES-256 + DPAPI):", Font = RetroTheme.BoldFont, AutoSize = true, Margin = new Padding(0, 6, 12, 0) };
            Button btnRestore = new Button { Text = "Restaurar...", AutoSize = true, Padding = new Padding(8, 3, 8, 3) };
            Button btnDelete = new Button { Text = "Eliminar permanentemente", AutoSize = true, Padding = new Padding(8, 3, 8, 3) };
            Button btnQRefresh = new Button { Text = "Refrescar", AutoSize = true, Padding = new Padding(8, 3, 8, 3) };

            btnRestore.Click += delegate { RestoreSelectedQuarantine(); };
            btnDelete.Click += delegate { DeleteSelectedQuarantine(); };
            btnQRefresh.Click += delegate { LoadQuarantineGrid(); };

            RetroTheme.SetTip(_tip, btnRestore, "Descifra el archivo seleccionado (AES-256 + DPAPI) y lo devuelve a su ruta original.");
            RetroTheme.SetTip(_tip, btnDelete, "Borra definitivamente el archivo cifrado de la carpeta de cuarentena.");
            RetroTheme.SetTip(_tip, btnQRefresh, "Recarga el listado de archivos aislados en cuarentena.");

            qBar.Controls.AddRange(new Control[] { lblQTitle, btnRestore, btnDelete, btnQRefresh });

            _gridQuarantine = CreateStandardGrid();
            _gridQuarantine.Columns.Add("Date", "Fecha");
            _gridQuarantine.Columns.Add("Threat", "Amenaza");
            _gridQuarantine.Columns.Add("Size", "Tamaño");
            _gridQuarantine.Columns.Add("Original", "Ruta original");

            page.Controls.Add(_gridQuarantine);
            page.Controls.Add(qBar);
            page.Controls.Add(svcBox);
            page.Controls.Add(head);
            return page;
        }

        private Panel BuildUpdatePage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            Label head = CreateSectionHeading("Actualización de base de firmas y motor ClamAV");

            Panel infoCard = new Panel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = RetroTheme.PanelLight,
                Padding = new Padding(12, 10, 12, 12)
            };
            infoCard.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(RetroTheme.SidebarBorder))
                    e.Graphics.DrawRectangle(p, 0, 0, infoCard.Width - 1, infoCard.Height - 1);
            };
            FlowLayoutPanel infoStack = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink
            };
            _lblUpdateEngine = new Label { Text = "Motor: comprobando...", Font = RetroTheme.BoldFont, Margin = new Padding(0, 0, 0, 4), AutoSize = true };
            _lblUpdateSignatures = new Label { Text = "Firmas: comprobando...", Margin = new Padding(0, 0, 0, 4), AutoSize = true };
            _lblUpdateLastRun = new Label { Text = "Última actualización: -", Margin = new Padding(0, 0, 0, 8), AutoSize = true };

            FlowLayoutPanel btns = new FlowLayoutPanel
            {
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = true,
                Margin = new Padding(0)
            };
            _btnUpdateRun = new Button { Text = "Actualizar Firmas Ahora (freshclam)", AutoSize = true, Font = RetroTheme.BoldFont, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 8, 4) };
            _btnUpdateInstallClam = new Button { Text = "Instalar / Verificar ClamAV...", AutoSize = true, Padding = new Padding(8, 4, 8, 4), Margin = new Padding(0, 0, 0, 4) };
            _btnUpdateRun.Click += async delegate { await RunUpdateAsync(); };
            _btnUpdateInstallClam.Click += async delegate { await InstallClamAvAsync(); };
            RetroTheme.SetTip(_tip, _btnUpdateRun, "Descarga definiciones actualizadas (daily.cvd, main.cvd, bytecode.cvd) mediante freshclam y recarga clamd.");
            RetroTheme.SetTip(_tip, _btnUpdateInstallClam, "Descarga e instala los binarios oficiales de ClamAV si no están presentes en el equipo.");
            btns.Controls.AddRange(new Control[] { _btnUpdateRun, _btnUpdateInstallClam });
            infoStack.Controls.AddRange(new Control[] { _lblUpdateEngine, _lblUpdateSignatures, _lblUpdateLastRun, btns });
            infoCard.Controls.Add(infoStack);

            _progressUpdate = new ProgressBar { Dock = DockStyle.Top, Height = 16 };
            _lstUpdateLog = new ListBox
            {
                Dock = DockStyle.Fill,
                Font = new Font("Consolas", 8.5f),
                HorizontalScrollbar = true,
                BorderStyle = BorderStyle.Fixed3D
            };

            page.Controls.Add(_lstUpdateLog);
            page.Controls.Add(_progressUpdate);
            page.Controls.Add(infoCard);
            page.Controls.Add(head);
            return page;
        }

        private Panel BuildLicensePage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            Label head = CreateSectionHeading("Licencia y Términos Legales");

            TextBox txt = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.White,
                BorderStyle = BorderStyle.Fixed3D,
                Font = RetroTheme.BaseFont,
                Text =
                    "AVISO DE HOMENAJE INDEPENDIENTE:\r\n" +
                    "OPER Antivirus (OpenPER) es un proyecto de software libre creado como homenaje visual y funcional.\r\n" +
                    "No está afiliado, patrocinado ni respaldado por PER SYSTEMS S.A., ni redistribuye binarios " +
                    "o bases de firmas propietarias.\r\n\r\n" +
                    "LICENCIAS APLICABLES:\r\n" +
                    "1. Código C# y arquitectura de seguridad:\r\n" +
                    "   Adaptado del repositorio ClamGuard (https://github.com/davidcasascompetenciadigital-prog/ClamGuard)\r\n" +
                    "   bajo licencia Creative Commons Atribución-CompartirIgual 4.0 Internacional (CC BY-SA 4.0).\r\n" +
                    "   https://creativecommons.org/licenses/by-sa/4.0/\r\n\r\n" +
                    "2. Motor antivirus y actualizaciones de firmas:\r\n" +
                    "   ClamAV / clamd / freshclam (Cisco Systems, Inc. / Talos) bajo GNU General Public License v2 (GPLv2).\r\n" +
                    "   Los binarios oficiales de ClamAV se instalan o detectan por separado desde fuentes oficiales.\r\n\r\n" +
                    "3. Cifrado de cuarentena:\r\n" +
                    "   AES-256-CBC + HMAC-SHA256 con clave protegida mediante Windows DPAPI (LocalMachine)."
            };

            page.Controls.Add(txt);
            page.Controls.Add(head);
            return page;
        }

        private Panel BuildAdvancedPage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            Label head = CreateSectionHeading("Herramientas Avanzadas de Seguridad");

            Label hint = new Label
            {
                Text = "Pasa el cursor sobre cualquier botón o parámetro para ver cómo funciona y para qué sirve.",
                Dock = DockStyle.Top,
                AutoSize = true,
                ForeColor = Color.FromArgb(90, 90, 98),
                Padding = new Padding(0, 0, 0, 8)
            };

            FlowLayoutPanel tools = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                FlowDirection = FlowDirection.LeftToRight,
                Padding = new Padding(0, 4, 0, 10)
            };
            Button btnIoc = new Button { Text = "Escáner IOC (STIX2)...", AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 6, 4) };
            Button btnFw = new Button { Text = "Cortafuegos de Windows...", AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 6, 4) };
            Button btnDef = new Button { Text = "Restaurar Windows Defender", AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 6, 4) };
            Button btnDataDir = new Button { Text = "Abrir carpeta de datos...", AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 0, 4) };

            RetroTheme.SetTip(_tip, btnIoc,
                "Indicadores de Compromiso (STIX2): descarga feeds abiertos de amenazas (hashes SHA-256/MD5, IPs y dominios) " +
                "y busca coincidencias en procesos activos, tareas programadas, inicio de Windows, caché DNS y conexiones sin explorar todo el disco.");
            RetroTheme.SetTip(_tip, btnFw,
                "Controla Windows Defender Firewall (netsh advfirewall): permite cambiar entre Modo Activo (estándar), " +
                "Permitir todo o Bloquear todo para aislar el equipo ante un incidente de red.");
            RetroTheme.SetTip(_tip, btnDef,
                "Reactiva manualmente la protección en tiempo real de Microsoft Defender si fue pausada al iniciar la Vacuna " +
                "para evitar que dos antivirus analicen los mismos archivos al mismo tiempo.");
            RetroTheme.SetTip(_tip, btnDataDir,
                "Abre la carpeta " + AppPaths.DataDir + " donde se almacenan bases ClamAV, logs, configuración, cuarentena cifrada y tareas.");

            btnIoc.Click += delegate { using (IocDialog dlg = new IocDialog()) dlg.ShowDialog(this); };
            btnFw.Click += delegate { using (FirewallDialogRetro dlg = new FirewallDialogRetro()) dlg.ShowDialog(this); };
            btnDef.Click += async delegate
            {
                await Task.Run(() => Defender.Restore((lvl, m) => AppendLog(m)));
                RefreshAdvancedLabels();
                MessageBox.Show(this, "Estado de Windows Defender actualizado.", "Avanzado", MessageBoxButtons.OK, MessageBoxIcon.Information);
            };
            btnDataDir.Click += delegate
            {
                try { Process.Start(new ProcessStartInfo("explorer.exe", AppPaths.DataDir) { UseShellExecute = true }); } catch { }
            };
            tools.Controls.AddRange(new Control[] { btnIoc, btnFw, btnDef, btnDataDir });

            Panel cfgBox = new Panel { Dock = DockStyle.Fill, Padding = new Padding(4) };
            FlowLayoutPanel maxRow = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                FlowDirection = FlowDirection.LeftToRight,
                Padding = new Padding(0, 0, 0, 8)
            };
            Label lblMb = new Label { Text = "Tamaño máximo por archivo analizado (MB):", AutoSize = true, Margin = new Padding(0, 6, 8, 0) };
            _numMaxMb = new NumericUpDown { Minimum = 10, Maximum = 1024, Value = Math.Max(10, Math.Min(1024, _settings.MaxScanFileSizeMB)), Width = 80 };
            Button btnSaveMax = new Button { Text = "Aplicar", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };

            string maxTip = "Establece el tamaño límite por archivo (MaxFileSize, MaxScanSize y StreamMaxLength en clamd.conf / clamscan). " +
                            "Limitar archivos enormes (ej. 100-200 MB) evita consumo excesivo de RAM y pausas en imágenes ISO o instaladores.";
            RetroTheme.SetTip(_tip, lblMb, maxTip);
            RetroTheme.SetTip(_tip, _numMaxMb, maxTip + " Rango permitido: 10 a 1024 MB.");
            RetroTheme.SetTip(_tip, btnSaveMax, "Guarda el nuevo límite en settings.json y actualiza clamd.conf.");

            btnSaveMax.Click += delegate
            {
                _settings.MaxScanFileSizeMB = (int)_numMaxMb.Value;
                _settings.Save();
                ClamAv.WriteConfigs(_settings);
                MessageBox.Show(this, "Configuración guardada.", "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Information);
            };
            maxRow.Controls.AddRange(new Control[] { lblMb, _numMaxMb, btnSaveMax });

            _lblDefenderStatus = new Label { Dock = DockStyle.Top, Height = 26, AutoSize = false };
            _lblMonitoredPaths = new Label { Dock = DockStyle.Fill, AutoSize = false };
            RetroTheme.SetTip(_tip, _lblDefenderStatus,
                "Indica si OPER pausó temporalmente Microsoft Defender mientras la Vacuna residente está activa.");
            RetroTheme.SetTip(_tip, _lblMonitoredPaths,
                "Lista de rutas vigiladas en tiempo real mediante FileSystemWatcher por el servicio OpenPERResident; cada creación o modificación se envía a clamd.");
            RefreshAdvancedLabels();

            cfgBox.Controls.Add(_lblMonitoredPaths);
            cfgBox.Controls.Add(_lblDefenderStatus);
            cfgBox.Controls.Add(maxRow);

            page.Controls.Add(cfgBox);
            page.Controls.Add(tools);
            page.Controls.Add(hint);
            page.Controls.Add(head);
            return page;
        }

        private Panel BuildHelpPage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            Label head = CreateSectionHeading("Ayuda rápida de OpenPER Antivirus (OPER)");

            TextBox helpText = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.White,
                BorderStyle = BorderStyle.Fixed3D,
                Text =
                    "OPENPER ANTIVIRUS (OPER) — GUÍA RÁPIDA DE USO\r\n" +
                    "==============================================\r\n\r\n" +
                    "OPER es la abreviatura de OpenPER Antivirus, homenaje retro de código abierto sobre ClamAV.\r\n\r\n" +
                    "1. Actualizar antes del primer análisis:\r\n" +
                    "   Usa el botón 'Actualizar firmas' del encabezado carmesí o ve a 'Actualización' para descargar " +
                    "las definiciones daily.cvd, main.cvd y bytecode.cvd con freshclam.\r\n\r\n" +
                    "2. Explorar unidades y áreas críticas:\r\n" +
                    "   - Mi Equipo: muestra discos locales, unidades USB, lectores ópticos y carpetas añadidas.\r\n" +
                    "   - Áreas Críticas: preselecciona Descargas, Escritorio, Documentos y Temp del usuario.\r\n" +
                    "   - Memorias USB: filtra unidades extraíbles conectadas al equipo.\r\n\r\n" +
                    "3. Opciones de exploración:\r\n" +
                    "   - Eliminar Virus automáticamente: traslada las detecciones a cuarentena cifrada AES-256.\r\n" +
                    "   - Explorar todos los archivos: incluye documentos, imágenes y archivos de texto además de binarios.\r\n" +
                    "   - Explorar en archivos comprimidos: habilita --scan-archive=yes.\r\n" +
                    "   - Utilizar tecnología Wise Heuristics®: activa el análisis heurístico (--heuristic-alerts=yes).\r\n" +
                    "   - Eliminar Spyware & Adware: activa --detect-pua=yes.\r\n\r\n" +
                    "4. Protección Residente (Vacuna):\r\n" +
                    "   Instala e inicia el servicio OpenPERResident para vigilar carpetas críticas y mantener clamd activo."
            };

            page.Controls.Add(helpText);
            page.Controls.Add(head);
            return page;
        }

        private static Label CreateSectionHeading(string title)
        {
            return new Label
            {
                Text = title,
                Dock = DockStyle.Top,
                Height = 32,
                Font = RetroTheme.WorkspaceTitleFont,
                ForeColor = Color.FromArgb(55, 55, 60)
            };
        }

        private static DataGridView CreateStandardGrid()
        {
            return new DataGridView
            {
                Dock = DockStyle.Fill,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                ReadOnly = true,
                RowHeadersVisible = false,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                BackgroundColor = Color.White,
                BorderStyle = BorderStyle.Fixed3D
            };
        }

        private StatusStrip BuildStatusStrip()
        {
            StatusStrip strip = new StatusStrip
            {
                SizingGrip = false,
                BackColor = RetroTheme.ClassicGray
            };
            _statusEngine = new ToolStripStatusLabel("Motor: comprobando...") { BorderSides = ToolStripStatusLabelBorderSides.Right };
            _statusSigs = new ToolStripStatusLabel("Firmas: ...") { BorderSides = ToolStripStatusLabelBorderSides.Right };
            _statusService = new ToolStripStatusLabel("Vacuna: ...") { BorderSides = ToolStripStatusLabelBorderSides.Right };
            _statusDataDir = new ToolStripStatusLabel("Datos: " + AppPaths.DataDir)
            {
                Spring = true,
                TextAlign = ContentAlignment.MiddleLeft
            };
            strip.Items.AddRange(new ToolStripItem[] { _statusEngine, _statusSigs, _statusService, _statusDataDir });
            return strip;
        }

        private void SwitchPage(NavPage target)
        {
            _activePage = target;
            foreach (Panel p in _pages.Values) p.Visible = false;
            Panel selected;
            if (_pages.TryGetValue(target, out selected)) selected.Visible = true;

            foreach (KeyValuePair<NavPage, Control> kv in _navControls)
            {
                LinkLabel lnk = kv.Value as LinkLabel;
                if (lnk != null)
                {
                    bool active = kv.Key == target;
                    lnk.Font = active ? RetroTheme.BoldFont : RetroTheme.BaseFont;
                    lnk.LinkColor = active ? RetroTheme.ActiveLinkRed : Color.FromArgb(45, 45, 50);
                }
            }

            if (target == NavPage.MyComputer || target == NavPage.CriticalAreas || target == NavPage.UsbDrives)
                LoadDrivesForCurrentView();
            else if (target == NavPage.Resident)
                LoadQuarantineGrid();
            else if (target == NavPage.Tasks)
                LoadTasksGrid();
            else if (target == NavPage.Advanced)
                RefreshAdvancedLabels();
        }

        private void BindSettingsToUi()
        {
            _suppressOptionSave = true;
            _chkAutoQuarantine.Checked = _settings.AutoQuarantine;
            _chkScanAllFiles.Checked = _settings.ScanAllFiles;
            _chkScanArchives.Checked = _settings.ScanArchives;
            _chkWiseHeuristics.Checked = _settings.WiseHeuristics;
            _chkDetectPua.Checked = _settings.DetectPua;
            _suppressOptionSave = false;
        }

        private void SaveScanOptions()
        {
            if (_suppressOptionSave) return;
            _settings.AutoQuarantine = _chkAutoQuarantine.Checked;
            _settings.ScanAllFiles = _chkScanAllFiles.Checked;
            _settings.ScanArchives = _chkScanArchives.Checked;
            _settings.WiseHeuristics = _chkWiseHeuristics.Checked;
            _settings.DetectPua = _chkDetectPua.Checked;
            _settings.Save();
            ClamAv.WriteConfigs(_settings);
        }

        private void LoadDrivesForCurrentView()
        {
            _flowDrives.SuspendLayout();
            _flowDrives.Controls.Clear();
            _tileCheckBoxes.Clear();

            List<TargetItem> items = new List<TargetItem>();
            if (_activePage == NavPage.CriticalAreas)
            {
                _lblExploreHeadline.Text = "Áreas Críticas del sistema seleccionadas para análisis";
                foreach (string p in AppPaths.DefaultQuickScanPaths())
                {
                    items.Add(new TargetItem
                    {
                        Path = p,
                        Caption = Path.GetFileName(p.TrimEnd('\\')) + "\n(" + ShortPath(p) + ")",
                        ToolTipText = p,
                        IconKind = RetroIconKind.Folder,
                        CustomFolder = true
                    });
                }
            }
            else if (_activePage == NavPage.UsbDrives)
            {
                _lblExploreHeadline.Text = "Seleccione las memorias USB o unidades extraíbles a explorar";
                AddDriveItems(items, onlyRemovable: true);
            }
            else
            {
                _lblExploreHeadline.Text = "Seleccione las unidades a explorar con OPER Antivirus";
                AddDriveItems(items, onlyRemovable: false);
                foreach (string folder in _customFolders)
                {
                    items.Add(new TargetItem
                    {
                        Path = folder,
                        Caption = Path.GetFileName(folder.TrimEnd('\\')),
                        ToolTipText = folder,
                        IconKind = RetroIconKind.Folder,
                        CustomFolder = true
                    });
                }
            }

            if (items.Count == 0)
            {
                Label empty = new Label
                {
                    Text = _activePage == NavPage.UsbDrives
                        ? "No se detectaron memorias USB conectadas en este momento."
                        : "No se encontraron unidades disponibles.",
                    AutoSize = true,
                    ForeColor = Color.Gray,
                    Margin = new Padding(8, 16, 8, 8)
                };
                _flowDrives.Controls.Add(empty);
            }
            else
            {
                bool defaultChecked = _activePage == NavPage.CriticalAreas || _activePage == NavPage.UsbDrives;
                for (int i = 0; i < items.Count; i++)
                {
                    TargetItem item = items[i];
                    bool checkIt = defaultChecked || item.CustomFolder || (i == 0 && items.Count == 1);
                    _flowDrives.Controls.Add(CreateDriveTile(item, checkIt));
                }
            }

            _flowDrives.ResumeLayout();
            UpdateSelectedTargetsSummary();
        }

        private static void AddDriveItems(List<TargetItem> items, bool onlyRemovable)
        {
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady) continue;
                    if (onlyRemovable && d.DriveType != DriveType.Removable) continue;

                    string letter = d.Name.TrimEnd('\\');
                    string vol = string.IsNullOrWhiteSpace(d.VolumeLabel) ? DescribeDriveType(d.DriveType) : d.VolumeLabel;
                    items.Add(new TargetItem
                    {
                        Path = d.Name,
                        Caption = letter + "\n[" + vol + "]",
                        ToolTipText = string.Format("{0} ({1})", d.Name, vol),
                        IconKind = RetroArt.ClassifyDrive(d)
                    });
                }
                catch
                {
                }
            }
        }

        private Panel CreateDriveTile(TargetItem item, bool isChecked)
        {
            Panel tile = new Panel
            {
                Width = 114,
                Height = 84,
                BackColor = Color.Transparent,
                Margin = new Padding(6, 4, 6, 8),
                Cursor = Cursors.Hand
            };

            CheckBox chk = new CheckBox
            {
                Location = new Point(10, 14),
                Size = new Size(16, 16),
                BackColor = Color.Transparent,
                Checked = isChecked,
                Tag = item
            };
            chk.CheckedChanged += delegate { UpdateSelectedTargetsSummary(); };

            Bitmap bmp = RetroArt.CreateDriveBitmap(item.IconKind, 38);
            _ownedImages.Add(bmp);
            PictureBox pic = new PictureBox
            {
                Image = bmp,
                SizeMode = PictureBoxSizeMode.CenterImage,
                Location = new Point(34, 4),
                Size = new Size(44, 40),
                BackColor = Color.Transparent,
                Cursor = Cursors.Hand
            };
            Label lbl = new Label
            {
                Text = item.Caption,
                Location = new Point(2, 46),
                Size = new Size(110, 34),
                BackColor = Color.Transparent,
                TextAlign = ContentAlignment.TopCenter,
                Font = new Font("Tahoma", 7.75f),
                Cursor = Cursors.Hand
            };

            EventHandler toggle = delegate { chk.Checked = !chk.Checked; };
            tile.Click += toggle;
            pic.Click += toggle;
            lbl.Click += toggle;

            RetroTheme.SetTip(_tip, tile, item.ToolTipText);
            RetroTheme.SetTip(_tip, pic, item.ToolTipText);
            RetroTheme.SetTip(_tip, lbl, item.ToolTipText);

            _tileCheckBoxes.Add(chk);
            tile.Controls.AddRange(new Control[] { chk, pic, lbl });
            return tile;
        }

        private void SetAllTilesChecked(bool value)
        {
            foreach (CheckBox chk in _tileCheckBoxes) chk.Checked = value;
            UpdateSelectedTargetsSummary();
        }

        private List<string> GetSelectedTargets()
        {
            List<string> paths = new List<string>();
            foreach (CheckBox chk in _tileCheckBoxes)
            {
                if (!chk.Checked) continue;
                TargetItem item = chk.Tag as TargetItem;
                if (item != null && !AppPaths.ContainsPath(paths, item.Path))
                    paths.Add(item.Path);
            }
            return paths;
        }

        private void UpdateSelectedTargetsSummary()
        {
            List<string> paths = GetSelectedTargets();
            if (paths.Count == 0)
            {
                _lblExploreTargetsSummary.Text = "Unidades a Explorar: (ninguna seleccionada)";
                RetroTheme.SetTip(_tip, _lblExploreTargetsSummary, "");
            }
            else
            {
                string joined = string.Join(", ", paths);
                _lblExploreTargetsSummary.Text = "Unidades a Explorar: " + joined;
                RetroTheme.SetTip(_tip, _lblExploreTargetsSummary, joined);
            }
        }

        private void AddCustomFolder()
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = "Selecciona una carpeta adicional para explorar";
                if (fbd.ShowDialog(this) != DialogResult.OK) return;
                if (!AppPaths.ContainsPath(_customFolders, fbd.SelectedPath))
                {
                    _customFolders.Add(fbd.SelectedPath);
                    if (_activePage != NavPage.MyComputer) SwitchPage(NavPage.MyComputer);
                    else LoadDrivesForCurrentView();
                }
            }
        }

        private async Task RunDirectScanAsync()
        {
            if (_isBusy) return;
            List<string> targets = GetSelectedTargets();
            if (targets.Count == 0)
            {
                MessageBox.Show(this, "Selecciona al menos una unidad o carpeta para explorar.",
                    "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!ClamAv.HasDatabase(AppPaths.DatabaseDir))
            {
                DialogResult ask = MessageBox.Show(this,
                    "Aún no existe una base de firmas ClamAV descargada en " + AppPaths.DatabaseDir +
                    ".\n\n¿Deseas ejecutar la actualización ahora?",
                    "OPER Antivirus", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (ask == DialogResult.Yes)
                {
                    SwitchPage(NavPage.Update);
                    await RunUpdateAsync();
                }
                return;
            }

            await ExecuteScanAsync(targets, "Exploración Directa");
        }

        private async Task ExecuteScanAsync(List<string> targets, string label)
        {
            if (_isBusy) return;
            SaveScanOptions();
            SetBusyState(true);

            _operationCts = new CancellationTokenSource();
            _progressScan.Style = ProgressBarStyle.Marquee;
            _lblCountScanned.Text = "Ítems: 0";
            _lblCountInfected.Text = "Infectados: 0";
            _lblCountQuarantine.Text = "Cuarentena: 0";
            _lblCountErrors.Text = "Errores: 0";
            _lblCountDuration.Text = "Duración: 0.0 s";
            _lblScanStatus.Text = "Preparando exploración...";
            AppendLog("=== Inicio: " + label + " (" + string.Join(", ", targets) + ") ===");

            var progress = new Progress<ScanProgress>(p =>
            {
                if (p.TotalFiles > 0 && p.Percent > 0)
                {
                    _progressScan.Style = ProgressBarStyle.Blocks;
                    _progressScan.Value = Math.Max(0, Math.Min(100, p.Percent));
                }
                _lblCountScanned.Text = "Ítems: " + p.Files;
                _lblCountInfected.Text = "Infectados: " + p.Threats;
                _lblScanStatus.Text = string.IsNullOrEmpty(p.CurrentFile)
                    ? p.Phase
                    : p.Phase + ": " + Path.GetFileName(p.CurrentFile);
            });

            ScanResult res = await Task.Run(() =>
                Scanner.Scan(_settings, targets, _operationCts.Token, progress, (lvl, msg) => AppendLog(msg)));

            int quarantinedCount = 0;
            if (res.Threats.Count > 0)
            {
                foreach (ScanThreat t in res.Threats)
                {
                    string actionText = "Detectado";
                    if (_settings.AutoQuarantine)
                    {
                        QuarantineResult qr = await Task.Run(() => QuarantineStore.QuarantineFile(t.Path, t.Signature));
                        if (qr.Success)
                        {
                            quarantinedCount++;
                            actionText = "En cuarentena";
                            AppendLog("[CUARENTENA] " + t.Signature + " <- " + t.Path);
                        }
                        else
                        {
                            actionText = "Error: " + qr.Error;
                            AppendLog("[ERROR CUARENTENA] " + qr.Error);
                        }
                    }
                    AddThreatRow(t.Signature, t.Path, actionText);
                }
                LoadQuarantineGrid();
            }

            _progressScan.Style = ProgressBarStyle.Blocks;
            _progressScan.Value = res.Canceled || res.Failed ? 0 : 100;
            _lblCountScanned.Text = "Ítems: " + res.FilesScanned;
            _lblCountInfected.Text = "Infectados: " + res.Threats.Count;
            _lblCountQuarantine.Text = "Cuarentena: " + quarantinedCount;
            _lblCountErrors.Text = "Errores: " + res.Errors;
            _lblCountDuration.Text = string.Format("Duración: {0:0.0} s", res.Duration.TotalSeconds);
            _lblScanStatus.Text = res.Canceled ? "Cancelado." : (res.Failed ? res.Error : "Exploración completada.");
            _lblReportSummary.Text = string.Format("Último análisis ({0}): {1} ítems, {2} amenaza(s), {3} cuarentena.",
                res.Engine, res.FilesScanned, res.Threats.Count, quarantinedCount);

            SetBusyState(false);

            if (res.Failed && !res.Canceled)
            {
                MessageBox.Show(this, res.Error, "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            else if (res.Threats.Count > 0)
            {
                MessageBox.Show(this,
                    string.Format("Se detectaron {0} amenaza(s).\nEn cuarentena: {1}\nRevisa 'Reporte de Virus'.",
                        res.Threats.Count, quarantinedCount),
                    "Alerta de Seguridad - OPER", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private async Task RunUpdateAsync()
        {
            if (_isBusy) return;
            SetBusyState(true);
            _operationCts = new CancellationTokenSource();
            _progressUpdate.Style = ProgressBarStyle.Marquee;
            _lstUpdateLog.Items.Add(DateTime.Now.ToString("HH:mm:ss") + "  Iniciando freshclam...");

            UpdateResult upd = await Task.Run(() => ClamAv.RunFreshclam(_settings, _operationCts.Token, line =>
            {
                if (!IsDisposed)
                {
                    BeginInvoke(new Action(delegate
                    {
                        _lstUpdateLog.Items.Add(DateTime.Now.ToString("HH:mm:ss") + "  " + line);
                        _lstUpdateLog.TopIndex = Math.Max(0, _lstUpdateLog.Items.Count - 1);
                    }));
                }
            }));

            _progressUpdate.Style = ProgressBarStyle.Blocks;
            _progressUpdate.Value = upd.Success ? 100 : 0;
            _lstUpdateLog.Items.Add(DateTime.Now.ToString("HH:mm:ss") + "  " + upd.Message);
            SetBusyState(false);
            await RefreshEnvironmentStatusAsync();
        }

        private async Task InstallClamAvAsync()
        {
            if (_isBusy) return;
            SetBusyState(true);
            _operationCts = new CancellationTokenSource();
            _progressUpdate.Style = ProgressBarStyle.Marquee;
            var prog = new Progress<InstallProgress>(p =>
            {
                if (!p.Indeterminate)
                {
                    _progressUpdate.Style = ProgressBarStyle.Blocks;
                    _progressUpdate.Value = Math.Max(0, Math.Min(100, p.Percent));
                }
                _lstUpdateLog.Items.Add(DateTime.Now.ToString("HH:mm:ss") + "  " + p.Stage);
                _lstUpdateLog.TopIndex = Math.Max(0, _lstUpdateLog.Items.Count - 1);
            });

            InstallResult res = await Task.Run(() => ClamInstaller.Install(_settings, prog, _operationCts.Token, (lvl, msg) =>
            {
                if (!IsDisposed)
                {
                    BeginInvoke(new Action(delegate
                    {
                        _lstUpdateLog.Items.Add(DateTime.Now.ToString("HH:mm:ss") + "  " + msg);
                        _lstUpdateLog.TopIndex = Math.Max(0, _lstUpdateLog.Items.Count - 1);
                    }));
                }
            }));

            _progressUpdate.Style = ProgressBarStyle.Blocks;
            _progressUpdate.Value = res.Success ? 100 : 0;
            SetBusyState(false);
            await RefreshEnvironmentStatusAsync();
            MessageBox.Show(this, res.Message, "Instalación de ClamAV", MessageBoxButtons.OK,
                res.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private async Task RefreshEnvironmentStatusAsync()
        {
            EngineInfo eng = null;
            SignatureInfo sig = null;
            ResidentState svcState = ResidentState.NotInstalled;
            AppState appState = null;

            await Task.Run(delegate
            {
                eng = ClamAv.QueryEngine(_settings);
                sig = ClamAv.GetSignatureInfo(AppPaths.DatabaseDir);
                svcState = ResidentService.GetState();
                appState = StateStore.Load();
            });

            if (IsDisposed) return;

            string engineName = eng != null && !string.IsNullOrEmpty(eng.Version) ? "ClamAV " + eng.Version : "ClamAV no instalado";
            string sigDate = sig != null && sig.Date.HasValue
                ? sig.Date.Value.ToString("dddd, d 'de' MMMM 'de' yyyy HH:mm:ss", CultureInfo.GetCultureInfo("es-ES"))
                : "sin firmas (pulsa Actualizar)";

            _lblBannerEngine.Text = engineName;
            _lblBannerUpdated.Text = "Actualizado al " + sigDate;
            _lblUpdateEngine.Text = "Motor detectado: " + engineName;
            _lblUpdateSignatures.Text = sig != null && sig.TotalBytes > 0
                ? string.Format("Base de firmas: {0} ({1})", sig.DateText, AppPaths.FormatBytes(sig.TotalBytes))
                : "Base de firmas: sin firmas descargadas";

            DateTime? lastUpd = appState != null ? AppState.ParseUtc(appState.LastUpdateUtc) : null;
            _lblUpdateLastRun.Text = "Último freshclam: " + (lastUpd.HasValue ? lastUpd.Value.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss") : "nunca");

            _statusEngine.Text = "Motor: " + engineName;
            _statusSigs.Text = "Firmas: " + (sig != null && sig.TotalBytes > 0 ? sig.DateText + " (" + AppPaths.FormatBytes(sig.TotalBytes) + ")" : "sin firmas");
            _statusService.Text = "Vacuna: " + ResidentService.DescribeState(svcState);

            _lblResidentState.Text = "Estado de la Vacuna: " + ResidentService.DescribeState(svcState);
            _btnSvcInstall.Enabled = svcState == ResidentState.NotInstalled;
            _btnSvcStart.Enabled = svcState == ResidentState.Stopped;
            _btnSvcStop.Enabled = svcState == ResidentState.Running;
            _btnSvcUninstall.Enabled = svcState != ResidentState.NotInstalled;

            _cachedEngine = eng;
            _cachedSignatures = sig;
        }

        private void ShowAboutPopup()
        {
            EngineInfo eng = _cachedEngine ?? ClamAv.QueryEngine(_settings);
            SignatureInfo sig = _cachedSignatures ?? ClamAv.GetSignatureInfo(AppPaths.DatabaseDir);
            using (AboutDialog dlg = new AboutDialog(eng, sig))
                dlg.ShowDialog(this);
        }

        private async Task ManageServiceAsync(string action)
        {
            string err = string.Empty;
            bool ok = await Task.Run(() =>
            {
                if (action == "install") return ResidentService.Install(out err);
                if (action == "start") return ResidentService.Start(out err);
                if (action == "stop") return ResidentService.Stop(out err);
                if (action == "uninstall") return ResidentService.Uninstall(out err);
                return false;
            });

            if (!ok)
                MessageBox.Show(this, err, "Protección Residente", MessageBoxButtons.OK, MessageBoxIcon.Warning);

            await RefreshEnvironmentStatusAsync();
        }

        private void LoadQuarantineGrid()
        {
            _gridQuarantine.Rows.Clear();
            List<QuarantineEntry> entries = QuarantineStore.List();
            foreach (QuarantineEntry e in entries)
            {
                int idx = _gridQuarantine.Rows.Add(e.DateText, e.ThreatName, e.SizeText, e.OriginalPath);
                _gridQuarantine.Rows[idx].Tag = e;
            }
        }

        private void RestoreSelectedQuarantine()
        {
            if (_gridQuarantine.SelectedRows.Count == 0) return;
            QuarantineEntry entry = _gridQuarantine.SelectedRows[0].Tag as QuarantineEntry;
            if (entry == null) return;

            DialogResult confirm = MessageBox.Show(this,
                "¿Restaurar '" + entry.OriginalPath + "' fuera de cuarentena?",
                "Cuarentena", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (confirm != DialogResult.Yes) return;

            string err;
            if (!QuarantineStore.Restore(entry, true, out err))
                MessageBox.Show(this, err, "Cuarentena", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            LoadQuarantineGrid();
        }

        private void DeleteSelectedQuarantine()
        {
            if (_gridQuarantine.SelectedRows.Count == 0) return;
            QuarantineEntry entry = _gridQuarantine.SelectedRows[0].Tag as QuarantineEntry;
            if (entry == null) return;

            DialogResult confirm = MessageBox.Show(this,
                "¿Eliminar permanentemente este archivo en cuarentena?",
                "Cuarentena", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            string err;
            if (!QuarantineStore.DeleteEntry(entry, out err))
                MessageBox.Show(this, err, "Cuarentena", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            LoadQuarantineGrid();
        }

        private void LoadTasksGrid()
        {
            _gridTasks.Rows.Clear();
            foreach (ScheduledScanTask t in ScheduledTaskStore.Load())
            {
                string targets = t.Targets != null ? string.Join("; ", t.Targets) : "";
                DateTime? dt = AppState.ParseUtc(t.LastRunUtc);
                string last = dt.HasValue ? dt.Value.ToLocalTime().ToString("dd/MM/yyyy HH:mm") : "Nunca";
                int idx = _gridTasks.Rows.Add(t.Name, t.Frequency, t.RunTime, targets, last, t.LastResult);
                _gridTasks.Rows[idx].Tag = t;
            }
        }

        private async Task RunSelectedTaskAsync()
        {
            if (_gridTasks.SelectedRows.Count == 0) return;
            ScheduledScanTask task = _gridTasks.SelectedRows[0].Tag as ScheduledScanTask;
            if (task == null || task.Targets == null || task.Targets.Count == 0) return;

            SwitchPage(NavPage.MyComputer);
            await ExecuteScanAsync(task.Targets, "Tarea: " + task.Name);

            List<ScheduledScanTask> tasks = ScheduledTaskStore.Load();
            ScheduledScanTask stored = tasks.Find(t => t.Id == task.Id);
            if (stored != null)
            {
                stored.LastRunUtc = AppState.ToUtc(DateTime.UtcNow);
                stored.LastResult = "Completada (" + DateTime.Now.ToString("HH:mm") + ")";
                ScheduledTaskStore.Save(tasks);
            }
            LoadTasksGrid();
        }

        private void RefreshAdvancedLabels()
        {
            _lblDefenderStatus.Text = Defender.HasPendingRestore()
                ? "Windows Defender: pausado temporalmente por OPER (pendiente de restauración)."
                : "Windows Defender: estado estándar del sistema.";
            _lblMonitoredPaths.Text = "Carpetas vigiladas por la Vacuna:\r\n- " +
                string.Join("\r\n- ", _settings.MonitorPaths ?? new List<string>());
        }

        private void ExportReportText()
        {
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Filter = "Archivo de texto (*.txt)|*.txt";
                sfd.FileName = "OPER-Reporte-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".txt";
                if (sfd.ShowDialog(this) != DialogResult.OK) return;

                List<string> lines = new List<string>();
                lines.Add("OPER Antivirus - Reporte de Virus y Exploración");
                lines.Add("Fecha: " + DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss"));
                lines.Add("");
                foreach (object item in _lstScanLog.Items) lines.Add(item.ToString());
                File.WriteAllLines(sfd.FileName, lines);
            }
        }

        private void AddThreatRow(string sig, string path, string action)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { BeginInvoke(new Action<string, string, string>(AddThreatRow), sig, path, action); return; }
            _gridThreats.Rows.Add(DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss"), sig, path, action);
        }

        private void AppendLog(string message)
        {
            if (IsDisposed || string.IsNullOrEmpty(message)) return;
            if (InvokeRequired) { BeginInvoke(new Action<string>(AppendLog), message); return; }
            _lstScanLog.Items.Add(DateTime.Now.ToString("HH:mm:ss") + "  " + message);
            _lstScanLog.TopIndex = Math.Max(0, _lstScanLog.Items.Count - 1);
        }

        private void SetBusyState(bool busy)
        {
            _isBusy = busy;
            _btnScanNow.Enabled = !busy;
            _btnStopScan.Enabled = busy;
            _btnQuickUpdate.Enabled = !busy;
            _btnUpdateRun.Enabled = !busy;
            _btnUpdateInstallClam.Enabled = !busy;
        }

        private void CancelCurrentOperation()
        {
            if (_operationCts != null && !_operationCts.IsCancellationRequested)
                _operationCts.Cancel();
        }

        private void DisposeOwnedImages()
        {
            foreach (Image img in _ownedImages)
            {
                try { img.Dispose(); } catch { }
            }
            _ownedImages.Clear();
        }

        private static string ShortPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return string.Empty;
            string p = path.TrimEnd('\\');
            return p.Length <= 26 ? p : "..." + p.Substring(p.Length - 23);
        }

        private static string DescribeDriveType(DriveType type)
        {
            switch (type)
            {
                case DriveType.Fixed: return "Disco Local";
                case DriveType.Removable: return "USB";
                case DriveType.CDRom: return "CD-ROM";
                case DriveType.Network: return "Red";
                default: return "Unidad";
            }
        }
    }
}
