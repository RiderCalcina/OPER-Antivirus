using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Media;
using System.Runtime.InteropServices;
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
        private readonly Dictionary<RetroIconKind, Bitmap> _driveIconCache = new Dictionary<RetroIconKind, Bitmap>();
        private static readonly Font TileLabelFont = new Font("Tahoma", 7.75f);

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
        private TabControl _exploreTabs;
        private Label _lblExploreTargetsSummary;
        private FlowLayoutPanel _flowDrives;
        private Button _btnAddFolder;
        private Button _btnSelectAll;
        private Button _btnSelectNone;
        private Button _btnRefreshDrives;
        private Button _btnRecoverHidden;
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
        private Button _btnUsbRecoverTab;
        private TabPage _tabQuarantine;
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

        // Monitor en bandeja del sistema (junto al reloj) + animación de icono
        private readonly bool _startInTray;
        private NotifyIcon _trayIcon;
        private ContextMenuStrip _trayMenu;
        private ToolStripMenuItem _trayVacunaItem;
        private ToolStripMenuItem _trayMinimizeItem;
        private ToolStripMenuItem _trayAnimateItem;
        private System.Windows.Forms.Timer _trayAnimTimer;
        private Icon[] _trayAnimFrames;
        private Icon _trayBaseIcon;
        private Icon _trayPausedIcon;
        private int _trayFrameIndex;
        private bool _residentRunning;
        private bool _trayBalloonShown;
        private CheckBox _chkMinimizeToTray;
        private CheckBox _chkAnimateTray;
        private CheckBox _chkScanUsbOnInsert;
        private CheckBox _chkCleanUsbShortcuts;
        private CheckBox _chkUnhideUsbFiles;
        private CheckBox _chkNotifyUsbEvents;
        private CheckBox _chkPlaySoundAlerts;
        private System.Windows.Forms.Timer _usbStatePollTimer;
        private DateTime _lastKnownStateWriteUtc = DateTime.MinValue;
        private string _lastSeenUsbEventUtc = string.Empty;
        private readonly HashSet<string> _knownSessionUsbRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private const int WM_DEVICECHANGE = 0x0219;
        private const int DBT_DEVICEARRIVAL = 0x8000;
        private const int DBT_DEVICEREMOVECOMPLETE = 0x8004;

        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        public MainForm(bool startInTray = false)
        {
            _startInTray = startInTray;
            _settings = AppSettings.Load();
            Text = "OPER Antivirus - Administrador de Componentes";
            AutoScaleMode = AutoScaleMode.Font;
            Font = RetroTheme.BaseFont;
            BackColor = RetroTheme.WindowBg;
            MinimumSize = new Size(720, 580);
            Size = new Size(750, 620);
            StartPosition = FormStartPosition.CenterScreen;
            try { Icon = RetroArt.LoadWindowIcon() ?? Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            _tip.AutoPopDelay = 15000;
            _tip.InitialDelay = 250;
            _tip.ReshowDelay = 150;
            _tip.ShowAlways = true;

            BuildLayout();
            InitializeTrayMonitor();
            SeedSessionUsbSnapshot();
            BindSettingsToUi();
            SwitchPage(NavPage.MyComputer);
            LoadDrivesForCurrentView();
            LoadTasksGrid();
            LoadQuarantineGrid();
            UpdateTrayVisualState();

            Resize += delegate
            {
                if (WindowState == FormWindowState.Minimized && _settings.MinimizeToTray)
                    HideToTray(showBalloon: !_trayBalloonShown);
            };

            Shown += async delegate
            {
                if (_startInTray) HideToTray(showBalloon: false);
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
                Padding = new Padding(6, 6, 6, 4)
            };
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 202));
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            body.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            Panel sidebar = BuildSidebar();
            Panel workspaceFrame = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.White,
                Padding = new Padding(1),
                Margin = new Padding(6, 0, 0, 0)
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
                Padding = new Padding(12, 10, 12, 8)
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
                Padding = new Padding(12, 6, 12, 8),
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
                Font = new Font("Trebuchet MS", 17f, FontStyle.Bold),
                AutoSize = true,
                Margin = new Padding(0)
            };
            Label lblEdition = new Label
            {
                Text = "TOTAL SECURITY",
                ForeColor = Color.FromArgb(255, 240, 225),
                BackColor = Color.Transparent,
                Font = new Font("Trebuchet MS", 9.5f, FontStyle.Bold),
                AutoSize = true,
                Margin = new Padding(8, 8, 0, 0)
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

            FlowLayoutPanel engineHelpRow = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Anchor = AnchorStyles.Right,
                BackColor = Color.Transparent,
                Margin = new Padding(0, 0, 0, 5),
                Padding = new Padding(0)
            };

            _lblBannerEngine = new Label
            {
                Text = "Motor antivirus",
                ForeColor = Color.FromArgb(255, 235, 235),
                BackColor = Color.Transparent,
                Font = RetroTheme.BoldFont,
                AutoSize = true,
                Margin = new Padding(0, 2, 6, 0)
            };

            Bitmap helpBmp = RetroArt.CreateDriveBitmap(RetroIconKind.HelpBadge, 18);
            _ownedImages.Add(helpBmp);
            PictureBox picHelp = new PictureBox
            {
                Image = helpBmp,
                SizeMode = PictureBoxSizeMode.CenterImage,
                Size = new Size(20, 20),
                BackColor = Color.Transparent,
                Cursor = Cursors.Hand,
                Margin = new Padding(2, 0, 0, 0)
            };
            picHelp.Click += delegate { SwitchPage(NavPage.Help); };
            RetroTheme.SetTip(_tip, picHelp, "Ayuda rápida de OpenPER Antivirus (OPER): guía sencilla paso a paso.");

            engineHelpRow.Controls.Add(_lblBannerEngine);
            engineHelpRow.Controls.Add(picHelp);

            _btnQuickUpdate = new Button
            {
                Text = "Actualizar ahora",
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
            rightStack.Controls.Add(engineHelpRow);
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
            Panel cardExplore = CreateSidebarCard(192, 130);
            Panel hdrExplore = CreateCrimsonBar("Explorar", 25, null, null);
            hdrExplore.Dock = DockStyle.Top;

            Panel exploreBody = new Panel { Dock = DockStyle.Fill, BackColor = Color.White, Padding = new Padding(6, 5, 6, 5) };
            Bitmap pcBmp = RetroArt.CreateDriveBitmap(RetroIconKind.Workstation, 42);
            _ownedImages.Add(pcBmp);
            PictureBox picPc = new PictureBox
            {
                Image = pcBmp,
                SizeMode = PictureBoxSizeMode.CenterImage,
                Location = new Point(8, 18),
                Size = new Size(46, 48)
            };
            LinkLabel lnkMyComputer = CreateNavLink("Mi Equipo", NavPage.MyComputer, new Point(62, 8));
            LinkLabel lnkCritical = CreateNavLink("Áreas Críticas", NavPage.CriticalAreas, new Point(62, 31));
            LinkLabel lnkUsb = CreateNavLink("Memorias USB", NavPage.UsbDrives, new Point(62, 54));
            LinkLabel lnkTasks = CreateNavLink("Tareas", NavPage.Tasks, new Point(62, 77));
            exploreBody.Controls.AddRange(new Control[] { picPc, lnkMyComputer, lnkCritical, lnkUsb, lnkTasks });
            cardExplore.Controls.Add(exploreBody);
            cardExplore.Controls.Add(hdrExplore);

            // Tarjeta 2: Reportes
            Panel cardReports = CreateSidebarCard(192, 56);
            Panel hdrReports = CreateCrimsonBar("Reportes", 25, null, null);
            hdrReports.Dock = DockStyle.Top;
            Panel reportsBody = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            LinkLabel lnkReport = CreateNavLink("Reporte de Virus", NavPage.VirusReport, new Point(16, 7));
            reportsBody.Controls.Add(lnkReport);
            cardReports.Controls.Add(reportsBody);
            cardReports.Controls.Add(hdrReports);

            // Barras carmesí individuales (como en el panel izquierdo original de PER 2011)
            Panel btnResident = CreateSidebarActionBar("Protección", NavPage.Resident, null,
                "Activa o detiene la protección automática en tiempo real y revisa archivos bloqueados.");
            Panel btnUpdate = CreateSidebarActionBar("Actualización", NavPage.Update, null,
                "Descarga las últimas vacunas contra virus nuevos e instala el motor si hace falta.");
            Panel btnLicense = CreateSidebarActionBar("Licencia", NavPage.License, null,
                "Información legal, derechos de autor y aviso de homenaje libre.");
            Panel btnAdvanced = CreateSidebarActionBar("Avanzado", NavPage.Advanced, null,
                "Herramientas extras: revisión rápida de internet y procesos, Cortafuegos de Windows y límites.");

            Panel btnAbout = CreateSidebarPopupBar("Acerca de", null, ShowAboutPopup,
                "Información sobre OpenPER Antivirus (OPER), versión, creador y fecha de vacunas.");

            RetroTheme.SetTip(_tip, lnkMyComputer, "Analiza discos del equipo, memorias, CD/DVD o cualquier carpeta que elijas.");
            RetroTheme.SetTip(_tip, lnkCritical, "Revisa rápido las carpetas donde suelen entrar virus: Descargas, Escritorio y Documentos.");
            RetroTheme.SetTip(_tip, lnkUsb, "Muestra solo memorias USB y discos externos conectados ahora.");
            RetroTheme.SetTip(_tip, lnkTasks, "Programa días y horas para que el antivirus revise tus archivos automáticamente.");
            RetroTheme.SetTip(_tip, lnkReport, "Consulta el historial de virus encontrados y guarda un resumen en texto.");

            stack.Controls.Add(cardExplore);
            stack.Controls.Add(cardReports);
            stack.Controls.Add(btnResident);
            stack.Controls.Add(btnUpdate);
            stack.Controls.Add(btnAdvanced);
            stack.Controls.Add(btnLicense);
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
                Width = 192,
                Height = 28,
                Padding = new Padding(1),
                BackColor = RetroTheme.SidebarBorder,
                Margin = new Padding(0, 0, 0, 4),
                Cursor = Cursors.Hand
            };
            Panel bar = CreateCrimsonBar(text, 26, leftIcon, onClick, tooltip, _tip);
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

            _lblExploreHeadline = CreateSectionHeading("Seleccione las unidades a explorar con OPER Antivirus");

            _exploreTabs = new TabControl
            {
                Dock = DockStyle.Fill,
                Font = RetroTheme.BaseFont,
                Padding = new Point(10, 4)
            };

            // Pestaña 1: Unidades y carpetas a explorar (espacio completo sin recortes)
            TabPage tabTargets = new TabPage("Unidades a explorar")
            {
                BackColor = Color.White,
                Padding = new Padding(8)
            };

            FlowLayoutPanel targetsTop = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.White,
                Padding = new Padding(0, 0, 0, 4)
            };

            _lblExploreTargetsSummary = new Label
            {
                Text = "Unidades a Explorar: (ninguna seleccionada)",
                Font = RetroTheme.BaseFont,
                ForeColor = Color.FromArgb(70, 70, 75),
                AutoEllipsis = true,
                Width = 580,
                Height = 20,
                TextAlign = ContentAlignment.MiddleLeft,
                Margin = new Padding(0, 0, 0, 4)
            };

            FlowLayoutPanel actionLinks = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = true,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.White,
                Margin = new Padding(0, 0, 0, 2)
            };
            _btnAddFolder = new Button { Text = "+ Carpeta...", AutoSize = true, Padding = new Padding(5, 2, 5, 2), Margin = new Padding(0, 0, 4, 2) };
            _btnSelectAll = new Button { Text = "Todas", AutoSize = true, Padding = new Padding(5, 2, 5, 2), Margin = new Padding(0, 0, 4, 2) };
            _btnSelectNone = new Button { Text = "Ninguna", AutoSize = true, Padding = new Padding(5, 2, 5, 2), Margin = new Padding(0, 0, 4, 2) };
            _btnRefreshDrives = new Button { Text = "Refrescar", AutoSize = true, Padding = new Padding(5, 2, 5, 2), Margin = new Padding(0, 0, 4, 2) };
            _btnRecoverHidden = new Button { Text = "Recuperar ocultos...", AutoSize = true, Padding = new Padding(5, 2, 5, 2), Margin = new Padding(0, 0, 0, 2) };

            RetroTheme.SetTip(_tip, _btnAddFolder, "Agrega una carpeta específica a la rejilla para incluirla en la exploración.");
            RetroTheme.SetTip(_tip, _btnSelectAll, "Marca todas las unidades y carpetas visibles.");
            RetroTheme.SetTip(_tip, _btnSelectNone, "Desmarca todas las unidades y carpetas seleccionadas.");
            RetroTheme.SetTip(_tip, _btnRefreshDrives, "Vuelve a detectar discos locales, memorias USB y lectores conectados.");
            RetroTheme.SetTip(_tip, _btnRecoverHidden, "Restaura carpetas y archivos ocultados por virus en las memorias USB seleccionadas, sin tocar archivos del sistema.");

            _btnAddFolder.Click += delegate { AddCustomFolder(); };
            _btnSelectAll.Click += delegate { SetAllTilesChecked(true); };
            _btnSelectNone.Click += delegate { SetAllTilesChecked(false); };
            _btnRefreshDrives.Click += delegate { LoadDrivesForCurrentView(); };
            _btnRecoverHidden.Click += async delegate { await RecoverHiddenUsbAsync(); };

            actionLinks.Controls.AddRange(new Control[] { _btnAddFolder, _btnSelectAll, _btnSelectNone, _btnRefreshDrives, _btnRecoverHidden });

            targetsTop.SizeChanged += delegate
            {
                int w = Math.Max(200, targetsTop.ClientSize.Width);
                _lblExploreTargetsSummary.Width = w;
                actionLinks.MaximumSize = new Size(w, 0);
            };
            targetsTop.Controls.AddRange(new Control[] { _lblExploreTargetsSummary, actionLinks });

            _flowDrives = new BufferedFlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.White,
                AutoScroll = true,
                Padding = new Padding(4, 6, 4, 6)
            };
            _flowDrives.Paint += delegate(object s, PaintEventArgs e)
            {
                RectangleF rect = ComputeExploreWatermarkRect(_flowDrives.ClientSize.Width, _flowDrives.ClientSize.Height);
                if (!rect.IsEmpty) RetroArt.DrawLookAndFeelWatermark(e.Graphics, rect);
            };
            _flowDrives.SizeChanged += delegate { _flowDrives.Invalidate(); };

            tabTargets.Controls.Add(_flowDrives);
            tabTargets.Controls.Add(targetsTop);

            // Pestaña 2: Opciones de exploración (tarjeta limpia al estilo de Protección)
            TabPage tabOptions = new TabPage("Opciones de exploración")
            {
                BackColor = Color.White,
                Padding = new Padding(10)
            };

            Panel optCard = new Panel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = RetroTheme.PanelLight,
                Padding = new Padding(12, 10, 12, 12)
            };
            optCard.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(RetroTheme.SidebarBorder))
                    e.Graphics.DrawRectangle(p, 0, 0, optCard.Width - 1, optCard.Height - 1);
            };

            FlowLayoutPanel optFlow = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.Transparent
            };
            Label optTitle = new Label
            {
                Text = "Configuración del análisis al explorar:",
                Font = RetroTheme.BoldFont,
                AutoSize = true,
                Margin = new Padding(0, 0, 0, 6)
            };
            _chkAutoQuarantine = CreateOptionCheck("Eliminar Virus automáticamente");
            _chkScanAllFiles = CreateOptionCheck("Explorar todos los archivos");
            _chkScanArchives = CreateOptionCheck("Explorar en archivos comprimidos");
            _chkWiseHeuristics = CreateOptionCheck("Utilizar tecnología Wise Heuristics®");
            _chkDetectPua = CreateOptionCheck("Eliminar Spyware && Adware");

            RetroTheme.SetTip(_tip, _chkAutoQuarantine, "Mueve automáticamente cualquier archivo peligroso a un lugar seguro (Cuarentena) para que no pueda dañar tu PC.");
            RetroTheme.SetTip(_tip, _chkScanAllFiles, "Revisa todo tipo de archivos. Si lo desactivas, analiza más rápido al enfocarse solo en programas y archivos de riesgo.");
            RetroTheme.SetTip(_tip, _chkScanArchives, "También revisa dentro de archivos empaquetados o comprimidos (como .zip, .rar o .7z).");
            RetroTheme.SetTip(_tip, _chkWiseHeuristics, "Usa análisis inteligente para descubrir amenazas nuevas o sospechosas que todavía no tienen vacuna conocida.");
            RetroTheme.SetTip(_tip, _chkDetectPua, "Detecta programas molestos que muestran publicidad, barras en el navegador o se instalan sin permiso.");

            Label optHint = new Label
            {
                Text = "Los cambios en estas opciones se guardan automáticamente para tus próximos análisis.",
                ForeColor = Color.FromArgb(80, 80, 90),
                AutoSize = true,
                Margin = new Padding(0, 8, 0, 0)
            };

            optFlow.Controls.AddRange(new Control[]
            {
                optTitle, _chkAutoQuarantine, _chkScanAllFiles, _chkScanArchives, _chkWiseHeuristics, _chkDetectPua, optHint
            });
            optCard.SizeChanged += delegate
            {
                int innerW = Math.Max(260, optCard.ClientSize.Width - optCard.Padding.Horizontal - 4);
                optTitle.MaximumSize = new Size(innerW, 0);
                optHint.MaximumSize = new Size(innerW, 0);
                optFlow.MaximumSize = new Size(innerW, 0);
            };
            optCard.Controls.Add(optFlow);
            tabOptions.Controls.Add(optCard);

            _exploreTabs.TabPages.AddRange(new TabPage[] { tabTargets, tabOptions });

            // Barra inferior compacta siempre visible: progreso + contadores a la izq, Detener + Explorar Ahora a la der
            Panel scanStrip = new Panel
            {
                Dock = DockStyle.Bottom,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = RetroTheme.PanelLight,
                Padding = new Padding(8, 7, 8, 7)
            };
            scanStrip.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(RetroTheme.SidebarBorder))
                    e.Graphics.DrawLine(p, 0, 0, scanStrip.Width, 0);
            };

            BufferedTableLayoutPanel bottomBar = new BufferedTableLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                ColumnCount = 2,
                RowCount = 1,
                BackColor = Color.Transparent,
                Margin = new Padding(0),
                Padding = new Padding(0)
            };
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            Panel progressCol = new Panel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.Transparent,
                Padding = new Padding(0, 0, 10, 0)
            };
            _progressScan = new ProgressBar
            {
                Dock = DockStyle.Top,
                Height = 13,
                Minimum = 0,
                Maximum = 100
            };

            FlowLayoutPanel countersRow = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = true,
                Padding = new Padding(0, 5, 0, 0)
            };
            _lblCountScanned = new Label { Text = "Archivos: 0", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 10, 0) };
            _lblCountInfected = new Label { Text = "Infectados: 0", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 10, 0) };
            _lblCountQuarantine = new Label { Text = "Cuarentena: 0", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 10, 0) };
            _lblCountErrors = new Label { Text = "Errores: 0", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 10, 0) };
            _lblCountDuration = new Label { Text = "Duración: 0.0 s", AutoSize = true, Font = RetroTheme.BoldFont, Margin = new Padding(0, 2, 10, 0) };
            _lblScanStatus = new Label
            {
                Text = "Listo para explorar.",
                AutoSize = true,
                ForeColor = Color.FromArgb(65, 65, 75),
                Margin = new Padding(0, 2, 0, 0)
            };
            countersRow.Controls.AddRange(new Control[]
            {
                _lblCountScanned, _lblCountInfected, _lblCountQuarantine, _lblCountErrors, _lblCountDuration, _lblScanStatus
            });
            progressCol.Controls.Add(countersRow);
            progressCol.Controls.Add(_progressScan);

            FlowLayoutPanel scanBtnFlow = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Anchor = AnchorStyles.Right,
                BackColor = Color.Transparent,
                Margin = new Padding(0, 2, 0, 0)
            };
            _btnStopScan = new Button
            {
                Text = "Detener",
                AutoSize = true,
                MinimumSize = new Size(76, 32),
                Padding = new Padding(8, 4, 8, 4),
                FlatStyle = FlatStyle.Standard,
                UseVisualStyleBackColor = true,
                Enabled = false,
                Margin = new Padding(0, 0, 6, 0)
            };
            _btnScanNow = new Button
            {
                Text = "Explorar Ahora",
                AutoSize = true,
                MinimumSize = new Size(122, 32),
                Padding = new Padding(10, 4, 10, 4),
                Font = RetroTheme.BoldFont,
                FlatStyle = FlatStyle.Standard,
                UseVisualStyleBackColor = true,
                Margin = new Padding(0)
            };
            _btnScanNow.Click += async delegate { await RunDirectScanAsync(); };
            _btnStopScan.Click += delegate { CancelCurrentOperation(); };
            scanBtnFlow.Controls.Add(_btnStopScan);
            scanBtnFlow.Controls.Add(_btnScanNow);

            bottomBar.Controls.Add(progressCol, 0, 0);
            bottomBar.Controls.Add(scanBtnFlow, 1, 0);
            scanStrip.Controls.Add(bottomBar);

            page.Controls.Add(_exploreTabs);
            page.Controls.Add(scanStrip);
            page.Controls.Add(_lblExploreHeadline);
            return page;
        }

        private static RectangleF ComputeExploreWatermarkRect(int areaWidth, int flowHeight)
        {
            Bitmap bmp = RetroArt.GetLookAndFeelBitmap();
            if (bmp == null) return RectangleF.Empty;

            if (areaWidth < 180 || flowHeight < 110) return RectangleF.Empty;

            float aspect = (float)bmp.Width / bmp.Height;
            float drawH = Math.Min(250f, Math.Max(110f, flowHeight * 0.85f));
            float drawW = drawH * aspect;
            float maxW = areaWidth * 0.38f;
            if (drawW > maxW)
            {
                drawW = maxW;
                drawH = drawW / aspect;
            }

            float x = areaWidth - drawW - 8f;
            float y = Math.Max(4f, flowHeight - drawH - 4f);
            return new RectangleF(x, y, drawW, drawH);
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
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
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
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                FlowDirection = FlowDirection.LeftToRight,
                Padding = new Padding(0, 4, 0, 4)
            };
            Button btnExport = new Button { Text = "Guardar reporte (.txt)...", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
            Button btnOpenLogs = new Button { Text = "Ver carpeta de registros", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
            Button btnClear = new Button { Text = "Limpiar lista", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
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
            Label head = CreateSectionHeading("Protección en Tiempo Real y Cuarentena");

            TabControl tabs = new TabControl
            {
                Dock = DockStyle.Fill,
                Font = RetroTheme.BaseFont,
                Padding = new Point(10, 4)
            };

            // Pestaña 1: Protección automática y Monitor junto al reloj
            TabPage tabRealtime = new TabPage("Protección automática")
            {
                BackColor = Color.White,
                Padding = new Padding(10)
            };

            Panel svcBox = new Panel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = RetroTheme.PanelLight,
                Padding = new Padding(12, 10, 12, 12)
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
                Text = "Protección automática (Vacuna): consultando...",
                Font = new Font("Tahoma", 9.5f, FontStyle.Bold),
                Margin = new Padding(0, 0, 0, 4),
                AutoSize = true
            };
            _lblResidentDetail = new Label
            {
                Text = "Vigila tu equipo y memorias USB en segundo plano para bloquear amenazas al instante.",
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
            _btnSvcInstall = new Button { Text = "Instalar", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 4) };
            _btnSvcStart = new Button { Text = "Activar", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 4) };
            _btnSvcStop = new Button { Text = "Detener", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 4) };
            _btnSvcUninstall = new Button { Text = "Quitar", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 4) };
            Button btnSvcRefresh = new Button { Text = "Actualizar", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 0, 4) };

            _btnSvcInstall.Click += async delegate { await ManageServiceAsync("install"); };
            _btnSvcStart.Click += async delegate { await ManageServiceAsync("start"); };
            _btnSvcStop.Click += async delegate { await ManageServiceAsync("stop"); };
            _btnSvcUninstall.Click += async delegate { await ManageServiceAsync("uninstall"); };
            btnSvcRefresh.Click += async delegate { await RefreshEnvironmentStatusAsync(); };

            RetroTheme.SetTip(_tip, _btnSvcInstall, "Prepara la protección automática para que funcione en segundo plano cuando enciendas tu PC.");
            RetroTheme.SetTip(_tip, _btnSvcStart, "Enciende la vigilancia en tiempo real para revisar archivos nuevos y memorias USB automáticamente.");
            RetroTheme.SetTip(_tip, _btnSvcStop, "Pausa la vigilancia automática de OPER y reactiva la protección integrada de Windows si hace falta.");
            RetroTheme.SetTip(_tip, _btnSvcUninstall, "Desactiva y quita la protección automática instalada en Windows.");
            RetroTheme.SetTip(_tip, btnSvcRefresh, "Vuelve a comprobar si la protección automática está encendida o detenida.");

            svcBtns.Controls.AddRange(new Control[] { _btnSvcInstall, _btnSvcStart, _btnSvcStop, _btnSvcUninstall, btnSvcRefresh });
            svcStack.Controls.AddRange(new Control[] { _lblResidentState, _lblResidentDetail, svcBtns });
            svcBox.SizeChanged += delegate
            {
                int innerW = Math.Max(260, svcBox.ClientSize.Width - svcBox.Padding.Horizontal - 4);
                _lblResidentDetail.MaximumSize = new Size(innerW, 0);
                svcBtns.MaximumSize = new Size(innerW, 0);
                svcStack.MaximumSize = new Size(innerW, 0);
            };
            svcBox.Controls.Add(svcStack);

            GroupBox grpTray = new GroupBox
            {
                Text = "Monitor junto al reloj (bandeja del sistema)",
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.White,
                Padding = new Padding(12, 8, 12, 10)
            };
            FlowLayoutPanel trayStack = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink
            };
            _chkMinimizeToTray = new CheckBox
            {
                Text = "Minimizar junto al reloj al bajar la ventana",
                AutoSize = true,
                Margin = new Padding(0, 2, 0, 4)
            };
            _chkAnimateTray = new CheckBox
            {
                Text = "Animar el icono del antivirus junto al reloj",
                AutoSize = true,
                Margin = new Padding(0, 2, 0, 4)
            };
            _chkPlaySoundAlerts = new CheckBox
            {
                Text = "Reproducir un sonido de alerta cuando haya un aviso",
                AutoSize = true,
                Margin = new Padding(0, 2, 0, 2)
            };
            RetroTheme.SetTip(_tip, _chkMinimizeToTray,
                "Al minimizar la ventana, OPER sigue protegiéndote oculto junto al reloj de Windows.");
            RetroTheme.SetTip(_tip, _chkAnimateTray,
                "Muestra una pequeña animación giratoria en el icono junto al reloj cuando la protección o un análisis están activos.");
            RetroTheme.SetTip(_tip, _chkPlaySoundAlerts,
                "Reproduce un sonido breve del sistema cuando se bloquea una amenaza o finaliza la revisión de una USB.");

            _chkMinimizeToTray.CheckedChanged += delegate { SaveTrayOptionsFromUi(); };
            _chkAnimateTray.CheckedChanged += delegate { SaveTrayOptionsFromUi(); };
            _chkPlaySoundAlerts.CheckedChanged += delegate { SaveTrayOptionsFromUi(); };

            trayStack.Controls.AddRange(new Control[] { _chkMinimizeToTray, _chkAnimateTray, _chkPlaySoundAlerts });
            grpTray.Controls.Add(trayStack);

            Panel gapRealtime = new Panel { Dock = DockStyle.Top, Height = 10, BackColor = Color.White };
            tabRealtime.Controls.Add(grpTray);
            tabRealtime.Controls.Add(gapRealtime);
            tabRealtime.Controls.Add(svcBox);

            // Pestaña 2: Escudo USB
            TabPage tabUsb = new TabPage("Escudo USB")
            {
                BackColor = Color.White,
                Padding = new Padding(10)
            };

            Panel usbBox = new Panel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = RetroTheme.PanelLight,
                Padding = new Padding(12, 10, 12, 12)
            };
            usbBox.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(RetroTheme.SidebarBorder))
                    e.Graphics.DrawRectangle(p, 0, 0, usbBox.Width - 1, usbBox.Height - 1);
            };
            FlowLayoutPanel usbStack = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink
            };
            Label usbTitle = new Label
            {
                Text = "Al conectar una memoria USB o disco extraíble:",
                Font = RetroTheme.BoldFont,
                AutoSize = true,
                Margin = new Padding(0, 0, 0, 6)
            };
            _chkScanUsbOnInsert = new CheckBox
            {
                Text = "Revisar automáticamente la memoria USB al conectarla",
                AutoSize = true,
                Margin = new Padding(0, 2, 0, 4)
            };
            _chkCleanUsbShortcuts = new CheckBox
            {
                Text = "Bloquear accesos directos falsos y archivos autorun peligrosos",
                AutoSize = true,
                Margin = new Padding(0, 2, 0, 4)
            };
            _chkUnhideUsbFiles = new CheckBox
            {
                Text = "Recuperar carpetas y archivos ocultados por virus en la USB",
                AutoSize = true,
                Margin = new Padding(0, 2, 0, 4)
            };
            _chkNotifyUsbEvents = new CheckBox
            {
                Text = "Mostrar un aviso junto al reloj cuando se revise una USB",
                AutoSize = true,
                Margin = new Padding(0, 2, 0, 2)
            };

            RetroTheme.SetTip(_tip, _chkScanUsbOnInsert,
                "Analiza automáticamente cualquier memoria USB apenas la conectes al equipo.");
            RetroTheme.SetTip(_tip, _chkCleanUsbShortcuts,
                "Detecta y aísla accesos directos falsos y archivos autorun peligrosos típicos de memorias USB sin borrar tus accesos sanos.");
            RetroTheme.SetTip(_tip, _chkUnhideUsbFiles,
                "Vuelve visibles las carpetas y documentos que algún virus USB haya ocultado en la memoria.");
            RetroTheme.SetTip(_tip, _chkNotifyUsbEvents,
                "Muestra un aviso discreto junto al reloj cuando se conecta o termina de revisarse una memoria USB.");

            _chkScanUsbOnInsert.CheckedChanged += delegate { SaveTrayOptionsFromUi(); };
            _chkCleanUsbShortcuts.CheckedChanged += delegate { SaveTrayOptionsFromUi(); };
            _chkUnhideUsbFiles.CheckedChanged += delegate { SaveTrayOptionsFromUi(); };
            _chkNotifyUsbEvents.CheckedChanged += delegate { SaveTrayOptionsFromUi(); };

            usbStack.Controls.AddRange(new Control[]
            {
                usbTitle, _chkScanUsbOnInsert, _chkCleanUsbShortcuts, _chkUnhideUsbFiles, _chkNotifyUsbEvents
            });
            usbBox.SizeChanged += delegate
            {
                int innerW = Math.Max(260, usbBox.ClientSize.Width - usbBox.Padding.Horizontal - 4);
                usbTitle.MaximumSize = new Size(innerW, 0);
                usbStack.MaximumSize = new Size(innerW, 0);
            };
            usbBox.Controls.Add(usbStack);

            FlowLayoutPanel usbActionBar = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = new Padding(0, 10, 0, 0)
            };
            _btnUsbRecoverTab = new Button
            {
                Text = "Recuperar archivos ocultos de USB ahora...",
                AutoSize = true,
                Padding = new Padding(10, 4, 10, 4)
            };
            _btnUsbRecoverTab.Click += async delegate { await RecoverHiddenUsbAsync(); };
            RetroTheme.SetTip(_tip, _btnUsbRecoverTab,
                "Restaura carpetas y archivos ocultos en las memorias USB conectadas ahora, sin tocar archivos del sistema.");
            usbActionBar.Controls.Add(_btnUsbRecoverTab);

            tabUsb.Controls.Add(usbActionBar);
            tabUsb.Controls.Add(usbBox);

            // Pestaña 3: Archivos en Cuarentena (espacio completo para la tabla)
            _tabQuarantine = new TabPage("Cuarentena (0)")
            {
                BackColor = Color.White,
                Padding = new Padding(8)
            };

            Label qHint = new Label
            {
                Text = "Los archivos aquí están aislados de forma segura y no pueden dañar tu equipo.",
                Dock = DockStyle.Top,
                AutoSize = true,
                ForeColor = Color.FromArgb(80, 80, 90),
                Padding = new Padding(0, 0, 0, 6)
            };
            FlowLayoutPanel qBar = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = new Padding(0, 0, 0, 6)
            };
            Button btnRestore = new Button { Text = "Devolver...", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 2) };
            Button btnDelete = new Button { Text = "Borrar del todo", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 2) };
            Button btnQRefresh = new Button { Text = "Actualizar", AutoSize = true, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 0, 2) };

            btnRestore.Click += delegate { RestoreSelectedQuarantine(); };
            btnDelete.Click += delegate { DeleteSelectedQuarantine(); };
            btnQRefresh.Click += delegate { LoadQuarantineGrid(); };

            RetroTheme.SetTip(_tip, btnRestore, "Saca el archivo seleccionado de cuarentena y lo devuelve a su carpeta original (úsalo solo si confías en él).");
            RetroTheme.SetTip(_tip, btnDelete, "Elimina para siempre el archivo sospechoso del equipo.");
            RetroTheme.SetTip(_tip, btnQRefresh, "Vuelve a cargar la lista de archivos aislados en cuarentena.");

            qBar.Controls.AddRange(new Control[] { btnRestore, btnDelete, btnQRefresh });

            _gridQuarantine = CreateStandardGrid();
            _gridQuarantine.Columns.Add("Date", "Fecha");
            _gridQuarantine.Columns.Add("Threat", "Amenaza");
            _gridQuarantine.Columns.Add("Size", "Tamaño");
            _gridQuarantine.Columns.Add("Original", "Ruta original");

            _tabQuarantine.Controls.Add(_gridQuarantine);
            _tabQuarantine.Controls.Add(qBar);
            _tabQuarantine.Controls.Add(qHint);

            tabs.TabPages.AddRange(new TabPage[] { tabRealtime, tabUsb, _tabQuarantine });

            page.Controls.Add(tabs);
            page.Controls.Add(head);
            return page;
        }

        private Panel BuildUpdatePage()
        {
            Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            Label head = CreateSectionHeading("Actualización de vacunas y motor antivirus");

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
            _lblUpdateEngine = new Label { Text = "Motor antivirus: comprobando...", Font = RetroTheme.BoldFont, Margin = new Padding(0, 0, 0, 4), AutoSize = true };
            _lblUpdateSignatures = new Label { Text = "Lista de virus: comprobando...", Margin = new Padding(0, 0, 0, 4), AutoSize = true };
            _lblUpdateLastRun = new Label { Text = "Última actualización: -", Margin = new Padding(0, 0, 0, 8), AutoSize = true };

            FlowLayoutPanel btns = new FlowLayoutPanel
            {
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = true,
                Margin = new Padding(0)
            };
            _btnUpdateRun = new Button { Text = "Buscar actualizaciones ahora", AutoSize = true, Font = RetroTheme.BoldFont, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 8, 4) };
            _btnUpdateInstallClam = new Button { Text = "Instalar o reparar motor...", AutoSize = true, Padding = new Padding(8, 4, 8, 4), Margin = new Padding(0, 0, 0, 4) };
            _btnUpdateRun.Click += async delegate { await RunUpdateAsync(); };
            _btnUpdateInstallClam.Click += async delegate { await InstallClamAvAsync(); };
            RetroTheme.SetTip(_tip, _btnUpdateRun, "Descarga por internet las definiciones más recientes para reconocer los virus nuevos.");
            RetroTheme.SetTip(_tip, _btnUpdateInstallClam, "Descarga o repara los archivos del motor antivirus si aún no están instalados en tu PC.");
            btns.Controls.AddRange(new Control[] { _btnUpdateRun, _btnUpdateInstallClam });
            infoStack.Controls.AddRange(new Control[] { _lblUpdateEngine, _lblUpdateSignatures, _lblUpdateLastRun, btns });
            infoCard.SizeChanged += delegate
            {
                int innerW = Math.Max(260, infoCard.ClientSize.Width - infoCard.Padding.Horizontal - 4);
                _lblUpdateEngine.MaximumSize = new Size(innerW, 0);
                _lblUpdateSignatures.MaximumSize = new Size(innerW, 0);
                _lblUpdateLastRun.MaximumSize = new Size(innerW, 0);
                btns.MaximumSize = new Size(innerW, 0);
                infoStack.MaximumSize = new Size(innerW, 0);
            };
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
            Label head = CreateSectionHeading("Opciones Avanzadas");

            Label hint = new Label
            {
                Text = "Pasa el cursor sobre cualquier botón u opción para ver una explicación sencilla.",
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
            Button btnIoc = new Button { Text = "Revisar memoria y red...", AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 6, 4) };
            Button btnFw = new Button { Text = "Cortafuegos de Windows...", AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 6, 4) };
            Button btnDef = new Button { Text = "Activar Windows Defender", AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 6, 4) };
            Button btnDataDir = new Button { Text = "Abrir carpeta del programa...", AutoSize = true, Padding = new Padding(10, 4, 10, 4), Margin = new Padding(0, 0, 0, 4) };

            RetroTheme.SetTip(_tip, btnIoc,
                "Busca rastros de intrusos conocidos en los programas abiertos, el inicio de Windows y las conexiones de internet sin tener que analizar todo el disco.");
            RetroTheme.SetTip(_tip, btnFw,
                "Controla qué conexiones de internet permite Windows. Útil para bloquear la red al instante en caso de emergencia.");
            RetroTheme.SetTip(_tip, btnDef,
                "Vuelve a encender la protección integrada de Microsoft Windows Defender si había quedado en pausa al activar la de OPER.");
            RetroTheme.SetTip(_tip, btnDataDir,
                "Abre la carpeta " + AppPaths.DataDir + " donde OPER guarda sus bases de virus, registros, cuarentena y tareas.");

            btnIoc.Click += delegate { using (IocDialog dlg = new IocDialog()) dlg.ShowDialog(this); };
            btnFw.Click += delegate { using (FirewallDialogRetro dlg = new FirewallDialogRetro()) dlg.ShowDialog(this); };
            btnDef.Click += async delegate
            {
                await Task.Run(() => Defender.Restore((lvl, m) => AppendLog(m)));
                RefreshAdvancedLabels();
                MessageBox.Show(this, "Estado de la protección integrada de Windows actualizado.", "Opciones Avanzadas", MessageBoxButtons.OK, MessageBoxIcon.Information);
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
            Label lblMb = new Label { Text = "Tamaño máximo por archivo a revisar (MB):", AutoSize = true, Margin = new Padding(0, 6, 8, 0) };
            _numMaxMb = new NumericUpDown { Minimum = 10, Maximum = 1024, Value = Math.Max(10, Math.Min(1024, _settings.MaxScanFileSizeMB)), Width = 80 };
            Button btnSaveMax = new Button { Text = "Guardar", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };

            string maxTip = "Evita que el análisis se vuelva muy lento con archivos gigantes (como videos largos o copias de discos). " +
                            "Un límite de 100 a 200 MB suele funcionar muy bien.";
            RetroTheme.SetTip(_tip, lblMb, maxTip);
            RetroTheme.SetTip(_tip, _numMaxMb, maxTip + " Valor permitido: de 10 a 1024 MB.");
            RetroTheme.SetTip(_tip, btnSaveMax, "Guarda el tamaño máximo elegido para los próximos análisis.");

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
                "Muestra si la protección integrada de Windows Defender está funcionando con normalidad o en pausa temporal.");
            RetroTheme.SetTip(_tip, _lblMonitoredPaths,
                "Carpetas que la protección automática vigila todo el tiempo para revisar archivos nuevos apenas aparezcan.");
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
                    "OPER (OpenPER Antivirus) es un antivirus gratuito de código abierto creado como homenaje al clásico PER Antivirus.\r\n\r\n" +
                    "1. Actualizar antes de revisar tu PC:\r\n" +
                    "   Pulsa 'Actualizar ahora' arriba a la derecha o entra en 'Actualización' para descargar las vacunas contra virus recientes.\r\n\r\n" +
                    "2. Elegir qué revisar:\r\n" +
                    "   - Mi Equipo: analiza discos de tu PC, memorias USB, CD/DVD o carpetas que agregues.\r\n" +
                    "   - Áreas Críticas: revisa rápido Descargas, Escritorio y Documentos (donde suelen entrar amenazas).\r\n" +
                    "   - Memorias USB: muestra solo las memorias o discos externos conectados.\r\n" +
                    "   - Tareas: programa análisis automáticos para que se ejecuten solos en la fecha y hora que elijas.\r\n\r\n" +
                    "3. Opciones de exploración:\r\n" +
                    "   - Eliminar Virus automáticamente: mueve cualquier archivo peligroso a Cuarentena para bloquearlo sin dañar tu PC.\r\n" +
                    "   - Explorar todos los archivos: revisa también fotos, música y documentos (desmárcalo para analizar más rápido).\r\n" +
                    "   - Explorar en archivos comprimidos: busca amenazas dentro de archivos .zip, .rar o .7z.\r\n" +
                    "   - Utilizar tecnología Wise Heuristics®: usa detección inteligente para encontrar amenazas nuevas o sospechosas.\r\n" +
                    "   - Eliminar Spyware & Adware: detecta programas molestos con publicidad no deseada.\r\n\r\n" +
                    "4. Protección automática, memorias USB y monitor junto al reloj:\r\n" +
                    "   En 'Protección' puedes activar la vigilancia continua, revisar memorias USB apenas se conecten, " +
                    "bloquear accesos directos falsos y recuperar archivos ocultados por virus (también desde 'Recuperar ocultos...' en Memorias USB), " +
                    "además de minimizar el programa junto al reloj de Windows con su icono animado."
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
            _statusSigs = new ToolStripStatusLabel("Base: ...") { BorderSides = ToolStripStatusLabelBorderSides.Right };
            _statusService = new ToolStripStatusLabel("Protección: ...") { BorderSides = ToolStripStatusLabelBorderSides.Right };
            _statusDataDir = new ToolStripStatusLabel("Carpeta: " + AppPaths.DataDir)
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
            {
                if (_exploreTabs != null && _exploreTabs.SelectedIndex != 0)
                    _exploreTabs.SelectedIndex = 0;
                LoadDrivesForCurrentView();
            }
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
            if (_chkMinimizeToTray != null) _chkMinimizeToTray.Checked = _settings.MinimizeToTray;
            if (_chkAnimateTray != null) _chkAnimateTray.Checked = _settings.AnimateTrayIcon;
            if (_chkScanUsbOnInsert != null) _chkScanUsbOnInsert.Checked = _settings.ScanRemovableDrives;
            if (_chkCleanUsbShortcuts != null) _chkCleanUsbShortcuts.Checked = _settings.CleanUsbShortcuts;
            if (_chkUnhideUsbFiles != null) _chkUnhideUsbFiles.Checked = _settings.UnhideUsbFiles;
            if (_chkNotifyUsbEvents != null) _chkNotifyUsbEvents.Checked = _settings.NotifyUsbEvents;
            if (_chkPlaySoundAlerts != null) _chkPlaySoundAlerts.Checked = _settings.PlaySoundAlerts;
            if (_trayMinimizeItem != null) _trayMinimizeItem.Checked = _settings.MinimizeToTray;
            if (_trayAnimateItem != null) _trayAnimateItem.Checked = _settings.AnimateTrayIcon;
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
            while (_flowDrives.Controls.Count > 0)
            {
                Control old = _flowDrives.Controls[0];
                _flowDrives.Controls.RemoveAt(0);
                try { old.Dispose(); } catch { }
            }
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
                    string freeInfo = d.TotalSize > 0
                        ? AppPaths.FormatBytes(d.AvailableFreeSpace) + " libre"
                        : DescribeDriveType(d.DriveType);
                    items.Add(new TargetItem
                    {
                        Path = d.Name,
                        Caption = letter + "\n[" + vol + "]\n" + freeInfo,
                        ToolTipText = d.TotalSize > 0
                            ? string.Format("{0} — {1} ({2} libres de {3})",
                                d.Name, vol, AppPaths.FormatBytes(d.AvailableFreeSpace), AppPaths.FormatBytes(d.TotalSize))
                            : string.Format("{0} ({1})", d.Name, vol),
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
                Width = 116,
                Height = 92,
                BackColor = Color.Transparent,
                Margin = new Padding(4, 3, 6, 6),
                Cursor = Cursors.Hand
            };

            CheckBox chk = new CheckBox
            {
                Location = new Point(8, 12),
                Size = new Size(16, 16),
                BackColor = Color.Transparent,
                Checked = isChecked,
                Tag = item
            };
            chk.CheckedChanged += delegate { UpdateSelectedTargetsSummary(); };

            Bitmap bmp;
            if (!_driveIconCache.TryGetValue(item.IconKind, out bmp) || bmp == null)
            {
                bmp = RetroArt.CreateDriveBitmap(item.IconKind, 36);
                _driveIconCache[item.IconKind] = bmp;
            }
            PictureBox pic = new PictureBox
            {
                Image = bmp,
                SizeMode = PictureBoxSizeMode.CenterImage,
                Location = new Point(36, 4),
                Size = new Size(42, 38),
                BackColor = Color.Transparent,
                Cursor = Cursors.Hand
            };
            Label lbl = new Label
            {
                Text = item.Caption,
                Location = new Point(3, 43),
                Size = new Size(110, 46),
                BackColor = Color.Transparent,
                TextAlign = ContentAlignment.TopCenter,
                AutoEllipsis = true,
                Font = TileLabelFont,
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
                    "Todavía no se ha descargado la lista de virus para revisar tu equipo.\n\n¿Quieres descargar las actualizaciones ahora?",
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

            ResetOperationCts();
            _progressScan.Style = ProgressBarStyle.Marquee;
            _lblCountScanned.Text = "Archivos: 0";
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
                _lblCountScanned.Text = "Archivos: " + p.Files;
                _lblCountInfected.Text = "Infectados: " + p.Threats;
                _lblScanStatus.Text = string.IsNullOrEmpty(p.CurrentFile)
                    ? p.Phase
                    : p.Phase + ": " + Path.GetFileName(p.CurrentFile);
            });

            UsbCleanReport usbReport = await Task.Run(() =>
                UsbShield.ProcessRemovableTargets(targets, _settings.CleanUsbShortcuts, _settings.UnhideUsbFiles,
                    _operationCts.Token, (lvl, msg) => AppendLog(msg)));

            ScanResult res = await Task.Run(() =>
                Scanner.Scan(_settings, targets, _operationCts.Token, progress, (lvl, msg) => AppendLog(msg)));

            int quarantinedCount = usbReport.TotalUsbThreats;
            foreach (ScanThreat ut in usbReport.Threats)
            {
                AddThreatRow(ut.Signature, ut.Path, "En cuarentena (USB)");
            }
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
            }
            if (quarantinedCount > 0) LoadQuarantineGrid();

            int totalThreats = usbReport.TotalUsbThreats + res.Threats.Count;
            _progressScan.Style = ProgressBarStyle.Blocks;
            _progressScan.Value = res.Canceled || res.Failed ? 0 : 100;
            _lblCountScanned.Text = "Archivos: " + res.FilesScanned;
            _lblCountInfected.Text = "Infectados: " + totalThreats;
            _lblCountQuarantine.Text = "Cuarentena: " + quarantinedCount;
            _lblCountErrors.Text = "Errores: " + res.Errors;
            _lblCountDuration.Text = string.Format("Duración: {0:0.0} s", res.Duration.TotalSeconds);
            _lblScanStatus.Text = res.Canceled
                ? "Cancelado."
                : (res.Failed ? res.Error : (usbReport.TotalUnhidden > 0
                    ? string.Format("Completado ({0} ocultos recuperados).", usbReport.TotalUnhidden)
                    : "Exploración completada."));
            _lblReportSummary.Text = string.Format("Último análisis ({0}): {1} archivos, {2} amenaza(s), {3} en cuarentena{4}.",
                res.Engine, res.FilesScanned, totalThreats, quarantinedCount,
                usbReport.TotalUnhidden > 0 ? string.Format(", {0} ocultos recuperados", usbReport.TotalUnhidden) : "");

            SetBusyState(false);

            if (_settings.PlaySoundAlerts && !res.Canceled)
            {
                try
                {
                    if (totalThreats > 0) SystemSounds.Exclamation.Play();
                    else if (!res.Failed) SystemSounds.Asterisk.Play();
                }
                catch { }
            }

            if (res.Failed && !res.Canceled)
            {
                MessageBox.Show(this, res.Error, "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            else if (totalThreats > 0)
            {
                MessageBox.Show(this,
                    string.Format("Se encontraron {0} amenaza(s).\nEnviadas a Cuarentena: {1}{2}\nPuedes ver los detalles en 'Reporte de Virus'.",
                        totalThreats, quarantinedCount,
                        usbReport.TotalUnhidden > 0 ? string.Format("\nArchivos/carpetas recuperados en USB: {0}", usbReport.TotalUnhidden) : ""),
                    "Alerta de Seguridad - OPER", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            else if (usbReport.TotalUnhidden > 0)
            {
                MessageBox.Show(this,
                    string.Format("Exploración completada sin virus.\nSe recuperaron {0} carpeta(s) y {1} archivo(s) oculto(s) en la memoria USB.",
                        usbReport.FoldersUnhidden, usbReport.FilesUnhidden),
                    "OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private async Task RunUpdateAsync()
        {
            if (_isBusy) return;
            SetBusyState(true);
            ResetOperationCts();
            _progressUpdate.Style = ProgressBarStyle.Marquee;
            AppendBoundedLogLine(_lstUpdateLog, DateTime.Now.ToString("HH:mm:ss") + "  Conectando para buscar nuevas vacunas...");

            UpdateResult upd = await Task.Run(() => ClamAv.RunFreshclam(_settings, _operationCts.Token, line =>
            {
                if (!IsDisposed)
                {
                    BeginInvoke(new Action(delegate
                    {
                        AppendBoundedLogLine(_lstUpdateLog, DateTime.Now.ToString("HH:mm:ss") + "  " + line);
                    }));
                }
            }));

            _progressUpdate.Style = ProgressBarStyle.Blocks;
            _progressUpdate.Value = upd.Success ? 100 : 0;
            AppendBoundedLogLine(_lstUpdateLog, DateTime.Now.ToString("HH:mm:ss") + "  " + upd.Message);
            SetBusyState(false);
            await RefreshEnvironmentStatusAsync();
        }

        private async Task InstallClamAvAsync()
        {
            if (_isBusy) return;
            SetBusyState(true);
            ResetOperationCts();
            _progressUpdate.Style = ProgressBarStyle.Marquee;
            var prog = new Progress<InstallProgress>(p =>
            {
                if (!p.Indeterminate)
                {
                    _progressUpdate.Style = ProgressBarStyle.Blocks;
                    _progressUpdate.Value = Math.Max(0, Math.Min(100, p.Percent));
                }
                AppendBoundedLogLine(_lstUpdateLog, DateTime.Now.ToString("HH:mm:ss") + "  " + p.Stage);
            });

            InstallResult res = await Task.Run(() => ClamInstaller.Install(_settings, prog, _operationCts.Token, (lvl, msg) =>
            {
                if (!IsDisposed)
                {
                    BeginInvoke(new Action(delegate
                    {
                        AppendBoundedLogLine(_lstUpdateLog, DateTime.Now.ToString("HH:mm:ss") + "  " + msg);
                    }));
                }
            }));

            _progressUpdate.Style = ProgressBarStyle.Blocks;
            _progressUpdate.Value = res.Success ? 100 : 0;
            SetBusyState(false);
            await RefreshEnvironmentStatusAsync();
            MessageBox.Show(this, res.Message, "Instalación del motor antivirus", MessageBoxButtons.OK,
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

            string engineName = eng != null && !string.IsNullOrEmpty(eng.Version) ? "ClamAV " + eng.Version : "no instalado";
            string sigDate = sig != null && sig.Date.HasValue
                ? sig.Date.Value.ToString("dddd, d 'de' MMMM 'de' yyyy HH:mm:ss", CultureInfo.GetCultureInfo("es-ES"))
                : "sin actualizaciones (pulsa Actualizar ahora)";

            _lblBannerEngine.Text = engineName == "no instalado" ? "Motor no instalado" : engineName;
            _lblBannerUpdated.Text = "Actualizado al " + sigDate;
            _lblUpdateEngine.Text = "Motor antivirus: " + (engineName == "no instalado" ? "aún no instalado" : "listo (" + engineName + ")");
            _lblUpdateSignatures.Text = sig != null && sig.TotalBytes > 0
                ? string.Format("Lista de virus: actualizada al {0} ({1})", sig.DateText, AppPaths.FormatBytes(sig.TotalBytes))
                : "Lista de virus: aún no descargada";

            DateTime? lastUpd = appState != null ? AppState.ParseUtc(appState.LastUpdateUtc) : null;
            _lblUpdateLastRun.Text = "Última búsqueda de actualizaciones: " + (lastUpd.HasValue ? lastUpd.Value.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss") : "nunca");

            _statusEngine.Text = "Motor: " + engineName;
            _statusSigs.Text = "Base: " + (sig != null && sig.TotalBytes > 0 ? sig.DateText + " (" + AppPaths.FormatBytes(sig.TotalBytes) + ")" : "sin base");
            _statusService.Text = "Protección: " + ResidentService.DescribeState(svcState);

            _lblResidentState.Text = "Protección automática (Vacuna): " + ResidentService.DescribeState(svcState);
            _btnSvcInstall.Enabled = svcState == ResidentState.NotInstalled;
            _btnSvcStart.Enabled = svcState == ResidentState.Stopped;
            _btnSvcStop.Enabled = svcState == ResidentState.Running;
            _btnSvcUninstall.Enabled = svcState != ResidentState.NotInstalled;

            _cachedEngine = eng;
            _cachedSignatures = sig;
            _residentRunning = (svcState == ResidentState.Running);
            if (_trayVacunaItem != null)
                _trayVacunaItem.Text = "Vacuna: " + ResidentService.DescribeState(svcState);
            UpdateTrayVisualState();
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
            if (_tabQuarantine != null)
                _tabQuarantine.Text = string.Format("Cuarentena ({0})", entries.Count);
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
                ? "Protección de Windows (Defender): en pausa mientras la de OPER está activa."
                : "Protección de Windows (Defender): funcionando con normalidad.";
            _lblMonitoredPaths.Text = "Carpetas vigiladas automáticamente:\r\n- " +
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

        private void ResetOperationCts()
        {
            if (_operationCts != null)
            {
                try { _operationCts.Dispose(); } catch { }
                _operationCts = null;
            }
            _operationCts = new CancellationTokenSource();
        }

        private static void AppendBoundedLogLine(ListBox listBox, string line, int maxItems = 2000)
        {
            listBox.BeginUpdate();
            try
            {
                while (listBox.Items.Count >= maxItems)
                    listBox.Items.RemoveAt(0);
                listBox.Items.Add(line);
                listBox.TopIndex = Math.Max(0, listBox.Items.Count - 1);
            }
            finally
            {
                listBox.EndUpdate();
            }
        }

        private void AppendLog(string message)
        {
            if (IsDisposed || string.IsNullOrEmpty(message)) return;
            if (InvokeRequired) { BeginInvoke(new Action<string>(AppendLog), message); return; }
            AppendBoundedLogLine(_lstScanLog, DateTime.Now.ToString("HH:mm:ss") + "  " + message);
        }

        private void SetBusyState(bool busy)
        {
            _isBusy = busy;
            _btnScanNow.Enabled = !busy;
            _btnStopScan.Enabled = busy;
            if (_btnRecoverHidden != null) _btnRecoverHidden.Enabled = !busy;
            if (_btnUsbRecoverTab != null) _btnUsbRecoverTab.Enabled = !busy;
            _btnQuickUpdate.Enabled = !busy;
            _btnUpdateRun.Enabled = !busy;
            _btnUpdateInstallClam.Enabled = !busy;
            UpdateTrayVisualState();
        }

        private void InitializeTrayMonitor()
        {
            _trayBaseIcon = RetroArt.LoadWindowIcon() ?? Icon;
            _trayPausedIcon = RetroArt.CreateTrayPausedIcon(32);
            _trayAnimFrames = RetroArt.CreateTrayAnimationFrames(32);

            _trayMenu = new ContextMenuStrip();
            ToolStripMenuItem openItem = new ToolStripMenuItem("Abrir OPER Antivirus") { Font = RetroTheme.BoldFont };
            openItem.Click += delegate { RestoreFromTray(); };

            ToolStripMenuItem quickScanItem = new ToolStripMenuItem("Exploración Rápida (Áreas Críticas)");
            quickScanItem.Click += async delegate
            {
                RestoreFromTray();
                SwitchPage(NavPage.CriticalAreas);
                await RunDirectScanAsync();
            };

            _trayVacunaItem = new ToolStripMenuItem("Vacuna: consultando...");
            _trayVacunaItem.Click += delegate
            {
                RestoreFromTray();
                SwitchPage(NavPage.Resident);
            };

            _trayAnimateItem = new ToolStripMenuItem("Animar icono junto al reloj") { CheckOnClick = true };
            _trayAnimateItem.CheckedChanged += delegate
            {
                if (_suppressOptionSave) return;
                _settings.AnimateTrayIcon = _trayAnimateItem.Checked;
                if (_chkAnimateTray != null)
                {
                    _suppressOptionSave = true;
                    _chkAnimateTray.Checked = _settings.AnimateTrayIcon;
                    _suppressOptionSave = false;
                }
                _settings.Save();
                UpdateTrayVisualState();
            };

            _trayMinimizeItem = new ToolStripMenuItem("Minimizar a la bandeja como monitor") { CheckOnClick = true };
            _trayMinimizeItem.CheckedChanged += delegate
            {
                if (_suppressOptionSave) return;
                _settings.MinimizeToTray = _trayMinimizeItem.Checked;
                if (_chkMinimizeToTray != null)
                {
                    _suppressOptionSave = true;
                    _chkMinimizeToTray.Checked = _settings.MinimizeToTray;
                    _suppressOptionSave = false;
                }
                _settings.Save();
            };

            ToolStripMenuItem exitItem = new ToolStripMenuItem("Salir de OPER Antivirus");
            exitItem.Click += delegate { Close(); };

            _trayMenu.Items.AddRange(new ToolStripItem[]
            {
                openItem,
                quickScanItem,
                new ToolStripSeparator(),
                _trayVacunaItem,
                _trayAnimateItem,
                _trayMinimizeItem,
                new ToolStripSeparator(),
                exitItem
            });

            _trayIcon = new NotifyIcon
            {
                Icon = _trayBaseIcon,
                Text = "OPER Antivirus - Monitor",
                ContextMenuStrip = _trayMenu,
                Visible = true
            };
            _trayIcon.DoubleClick += delegate { RestoreFromTray(); };

            _trayAnimTimer = new System.Windows.Forms.Timer { Interval = 260 };
            _trayAnimTimer.Tick += delegate
            {
                if (IsDisposed || _trayIcon == null || _trayAnimFrames == null || _trayAnimFrames.Length == 0) return;
                _trayFrameIndex = (_trayFrameIndex + 1) % _trayAnimFrames.Length;
                _trayIcon.Icon = _trayAnimFrames[_trayFrameIndex];
            };

            _usbStatePollTimer = new System.Windows.Forms.Timer { Interval = 2000 };
            _usbStatePollTimer.Tick += delegate { PollResidentUsbEvents(); };
            _usbStatePollTimer.Start();
        }

        private void SaveTrayOptionsFromUi()
        {
            if (_suppressOptionSave) return;
            if (_chkMinimizeToTray != null) _settings.MinimizeToTray = _chkMinimizeToTray.Checked;
            if (_chkAnimateTray != null) _settings.AnimateTrayIcon = _chkAnimateTray.Checked;
            if (_chkScanUsbOnInsert != null) _settings.ScanRemovableDrives = _chkScanUsbOnInsert.Checked;
            if (_chkCleanUsbShortcuts != null) _settings.CleanUsbShortcuts = _chkCleanUsbShortcuts.Checked;
            if (_chkUnhideUsbFiles != null) _settings.UnhideUsbFiles = _chkUnhideUsbFiles.Checked;
            if (_chkNotifyUsbEvents != null) _settings.NotifyUsbEvents = _chkNotifyUsbEvents.Checked;
            if (_chkPlaySoundAlerts != null) _settings.PlaySoundAlerts = _chkPlaySoundAlerts.Checked;
            _suppressOptionSave = true;
            if (_trayMinimizeItem != null) _trayMinimizeItem.Checked = _settings.MinimizeToTray;
            if (_trayAnimateItem != null) _trayAnimateItem.Checked = _settings.AnimateTrayIcon;
            _suppressOptionSave = false;
            _settings.Save();
            UpdateTrayVisualState();
        }

        private void UpdateTrayVisualState()
        {
            if (_trayIcon == null || _trayAnimTimer == null) return;

            bool shouldAnimate = _settings.AnimateTrayIcon && (_residentRunning || _isBusy);
            if (_isBusy)
                _trayIcon.Text = "OPER Antivirus - Explorando / Actualizando...";
            else if (_residentRunning)
                _trayIcon.Text = "OPER Antivirus - Vacuna activa";
            else
                _trayIcon.Text = "OPER Antivirus - Vacuna detenida";

            if (shouldAnimate && _trayAnimFrames != null && _trayAnimFrames.Length > 0)
            {
                _trayAnimTimer.Interval = _isBusy ? 140 : 260;
                if (!_trayAnimTimer.Enabled)
                {
                    _trayFrameIndex = 0;
                    _trayIcon.Icon = _trayAnimFrames[0];
                    _trayAnimTimer.Start();
                }
            }
            else
            {
                if (_trayAnimTimer.Enabled) _trayAnimTimer.Stop();
                if (_residentRunning || _isBusy)
                    _trayIcon.Icon = _trayBaseIcon ?? Icon;
                else
                    _trayIcon.Icon = _trayPausedIcon ?? _trayBaseIcon ?? Icon;
            }
        }

        private void HideToTray(bool showBalloon)
        {
            Hide();
            ShowInTaskbar = false;
            if (showBalloon && _trayIcon != null)
            {
                _trayBalloonShown = true;
                _trayIcon.ShowBalloonTip(2500, "OPER Antivirus",
                    "Minimizado como monitor junto al reloj.", ToolTipIcon.Info);
            }
        }

        private void RestoreFromTray()
        {
            Show();
            ShowInTaskbar = true;
            if (WindowState == FormWindowState.Minimized)
                WindowState = FormWindowState.Normal;
            Activate();
            try { SetForegroundWindow(Handle); } catch { }
        }

        protected override void WndProc(ref Message m)
        {
            if (Program.RestoreMessageId != 0 && m.Msg == Program.RestoreMessageId)
            {
                RestoreFromTray();
                return;
            }

            if (m.Msg == WM_DEVICECHANGE)
            {
                int eventCode = m.WParam.ToInt32();
                if (eventCode == DBT_DEVICEARRIVAL || eventCode == DBT_DEVICEREMOVECOMPLETE)
                {
                    BeginInvoke(new Action(delegate { HandleDeviceChange(eventCode == DBT_DEVICEARRIVAL); }));
                }
            }

            base.WndProc(ref m);
        }

        private void SeedSessionUsbSnapshot()
        {
            try
            {
                if (File.Exists(AppPaths.StateFile))
                {
                    _lastKnownStateWriteUtc = File.GetLastWriteTimeUtc(AppPaths.StateFile);
                    AppState st = StateStore.Load();
                    _lastSeenUsbEventUtc = st != null && !string.IsNullOrEmpty(st.LastUsbEventUtc)
                        ? st.LastUsbEventUtc
                        : string.Empty;
                }
            }
            catch { }

            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (d.DriveType == DriveType.Removable && d.IsReady)
                            _knownSessionUsbRoots.Add(d.RootDirectory.FullName);
                    }
                    catch { }
                }
            }
            catch { }
        }

        private void PollResidentUsbEvents()
        {
            if (IsDisposed || !_residentRunning) return;
            try
            {
                if (!File.Exists(AppPaths.StateFile)) return;
                DateTime writeUtc = File.GetLastWriteTimeUtc(AppPaths.StateFile);
                if (writeUtc <= _lastKnownStateWriteUtc) return;
                _lastKnownStateWriteUtc = writeUtc;

                AppState st = StateStore.Load();
                if (st == null || string.IsNullOrEmpty(st.LastUsbEventUtc)) return;
                if (string.Equals(st.LastUsbEventUtc, _lastSeenUsbEventUtc, StringComparison.Ordinal)) return;

                _lastSeenUsbEventUtc = st.LastUsbEventUtc;
                if (st.LastUsbHadThreats) LoadQuarantineGrid();

                if (_settings.PlaySoundAlerts)
                {
                    try
                    {
                        if (st.LastUsbHadThreats) SystemSounds.Exclamation.Play();
                        else SystemSounds.Asterisk.Play();
                    }
                    catch { }
                }

                if (_settings.NotifyUsbEvents && _trayIcon != null)
                {
                    string driveText = string.IsNullOrEmpty(st.LastUsbDrive) ? "Memoria USB" : "Memoria USB (" + st.LastUsbDrive + ")";
                    _trayIcon.ShowBalloonTip(4000, "OPER Antivirus - " + driveText,
                        string.IsNullOrEmpty(st.LastUsbSummary) ? "Revisión de memoria USB completada." : st.LastUsbSummary,
                        st.LastUsbHadThreats ? ToolTipIcon.Warning : ToolTipIcon.Info);
                }
            }
            catch
            {
            }
        }

        private async void HandleDeviceChange(bool isArrival)
        {
            if (IsDisposed) return;

            if (_activePage == NavPage.MyComputer || _activePage == NavPage.UsbDrives)
                LoadDrivesForCurrentView();

            HashSet<string> activeRemovable = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> newRoots = new List<string>();
            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (d.DriveType == DriveType.Removable && d.IsReady)
                        {
                            string root = d.RootDirectory.FullName;
                            activeRemovable.Add(root);
                            if (_knownSessionUsbRoots.Add(root) && isArrival)
                                newRoots.Add(root);
                        }
                    }
                    catch { }
                }
            }
            catch { }

            _knownSessionUsbRoots.RemoveWhere(r => !activeRemovable.Contains(r));

            if (newRoots.Count == 0) return;

            string joined = string.Join(", ", newRoots);
            AppendLog("[USB] Memoria conectada: " + joined);

            if (_residentRunning)
            {
                if (_settings.ScanRemovableDrives && _settings.NotifyUsbEvents && _trayIcon != null)
                {
                    _trayIcon.ShowBalloonTip(2500, "OPER Antivirus",
                        "Memoria USB detectada (" + joined + "). Revisando automáticamente...", ToolTipIcon.Info);
                }
                return;
            }

            if (_settings.ScanRemovableDrives && !_isBusy)
            {
                await RunAutoUsbArrivalAsync(newRoots);
            }
        }

        private async Task RunAutoUsbArrivalAsync(List<string> roots)
        {
            if (_isBusy || roots == null || roots.Count == 0) return;
            SetBusyState(true);
            ResetOperationCts();
            string joined = string.Join(", ", roots);
            if (_settings.NotifyUsbEvents && _trayIcon != null)
            {
                _trayIcon.ShowBalloonTip(2500, "OPER Antivirus - Protección USB",
                    "Revisando memoria USB (" + joined + ")...", ToolTipIcon.Info);
            }

            try
            {
                UsbCleanReport usbReport = await Task.Run(() =>
                    UsbShield.ProcessRemovableTargets(roots, _settings.CleanUsbShortcuts, _settings.UnhideUsbFiles,
                        _operationCts.Token, (lvl, msg) => AppendLog(msg)));

                foreach (ScanThreat ut in usbReport.Threats)
                    AddThreatRow(ut.Signature, ut.Path, "En cuarentena (USB)");

                ScanResult res = null;
                if (ClamAv.HasDatabase(AppPaths.DatabaseDir))
                {
                    res = await Task.Run(() =>
                        Scanner.Scan(_settings, roots, _operationCts.Token, null, (lvl, msg) => AppendLog(msg)));
                    if (res != null && res.Threats.Count > 0)
                    {
                        foreach (ScanThreat t in res.Threats)
                        {
                            string actionText = "Detectado";
                            if (_settings.AutoQuarantine)
                            {
                                QuarantineResult qr = await Task.Run(() => QuarantineStore.QuarantineFile(t.Path, t.Signature));
                                actionText = qr.Success ? "En cuarentena" : "Error: " + qr.Error;
                            }
                            AddThreatRow(t.Signature, t.Path, actionText);
                        }
                    }
                }

                int totalThreats = usbReport.TotalUsbThreats + (res != null ? res.Threats.Count : 0);
                if (totalThreats > 0) LoadQuarantineGrid();

                List<string> summaryParts = new List<string>();
                if (res != null && !res.Failed && !res.Canceled)
                    summaryParts.Add(string.Format("{0} archivo(s) analizados", res.FilesScanned));
                summaryParts.Add(totalThreats == 0 ? "Sin amenazas" : string.Format("{0} amenaza(s) detectada(s)", totalThreats));
                if (usbReport.TotalUnhidden > 0)
                    summaryParts.Add(string.Format("{0} ocultos recuperados", usbReport.TotalUnhidden));
                string summary = string.Join(" · ", summaryParts);

                if (_settings.PlaySoundAlerts)
                {
                    try
                    {
                        if (totalThreats > 0) SystemSounds.Exclamation.Play();
                        else SystemSounds.Asterisk.Play();
                    }
                    catch { }
                }

                if (_settings.NotifyUsbEvents && _trayIcon != null)
                {
                    _trayIcon.ShowBalloonTip(4000, "OPER Antivirus - USB (" + joined + ")",
                        summary, totalThreats > 0 ? ToolTipIcon.Warning : ToolTipIcon.Info);
                }
            }
            catch (Exception ex)
            {
                AppendLog("Error revisando USB automática: " + ex.Message);
            }
            finally
            {
                SetBusyState(false);
            }
        }

        private async Task RecoverHiddenUsbAsync()
        {
            if (_isBusy) return;
            List<string> selected = GetSelectedTargets();
            List<string> removable = new List<string>();
            for (int i = 0; i < selected.Count; i++)
            {
                if (UsbShield.IsRemovableDriveRoot(selected[i]))
                    removable.Add(selected[i]);
            }

            if (removable.Count == 0)
            {
                try
                {
                    foreach (DriveInfo d in DriveInfo.GetDrives())
                    {
                        if (d.DriveType == DriveType.Removable && d.IsReady)
                            removable.Add(d.RootDirectory.FullName);
                    }
                }
                catch { }
            }

            if (removable.Count == 0)
            {
                MessageBox.Show(this,
                    "No se detectó ninguna memoria USB conectada para recuperar archivos ocultos.",
                    "Memorias USB - OPER Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            SetBusyState(true);
            ResetOperationCts();
            _lblScanStatus.Text = "Recuperando archivos ocultos en USB...";
            try
            {
                UsbCleanReport report = await Task.Run(() =>
                    UsbShield.ProcessRemovableTargets(removable, _settings.CleanUsbShortcuts, unhideFiles: true,
                        _operationCts.Token, (lvl, msg) => AppendLog(msg)));

                foreach (ScanThreat ut in report.Threats)
                    AddThreatRow(ut.Signature, ut.Path, "En cuarentena (USB)");
                if (report.TotalUsbThreats > 0) LoadQuarantineGrid();

                _lblScanStatus.Text = report.BuildUserSummary();
                if (_settings.PlaySoundAlerts)
                {
                    try
                    {
                        if (report.TotalUsbThreats > 0) SystemSounds.Exclamation.Play();
                        else SystemSounds.Asterisk.Play();
                    }
                    catch { }
                }

                MessageBox.Show(this,
                    string.Format("Proceso completado en {0}:\n\n• Carpetas recuperadas: {1}\n• Archivos recuperados: {2}\n• Accesos directos falsos / autorun aislados: {3}",
                        string.Join(", ", removable), report.FoldersUnhidden, report.FilesUnhidden, report.TotalUsbThreats),
                    "Recuperación de USB - OPER Antivirus", MessageBoxButtons.OK,
                    report.TotalUsbThreats > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
            }
            finally
            {
                SetBusyState(false);
            }
        }

        private void CancelCurrentOperation()
        {
            if (_operationCts != null && !_operationCts.IsCancellationRequested)
                _operationCts.Cancel();
        }

        private void DisposeOwnedImages()
        {
            if (_usbStatePollTimer != null)
            {
                try { _usbStatePollTimer.Stop(); _usbStatePollTimer.Dispose(); } catch { }
                _usbStatePollTimer = null;
            }
            if (_trayAnimTimer != null)
            {
                try { _trayAnimTimer.Stop(); _trayAnimTimer.Dispose(); } catch { }
                _trayAnimTimer = null;
            }
            if (_trayIcon != null)
            {
                try { _trayIcon.Visible = false; _trayIcon.Dispose(); } catch { }
                _trayIcon = null;
            }
            if (_trayMenu != null)
            {
                try { _trayMenu.Dispose(); } catch { }
                _trayMenu = null;
            }
            if (_trayAnimFrames != null)
            {
                foreach (Icon f in _trayAnimFrames)
                {
                    try { if (f != null) f.Dispose(); } catch { }
                }
                _trayAnimFrames = null;
            }
            if (_trayPausedIcon != null)
            {
                try { _trayPausedIcon.Dispose(); } catch { }
                _trayPausedIcon = null;
            }
            if (_trayBaseIcon != null && _trayBaseIcon != Icon)
            {
                try { _trayBaseIcon.Dispose(); } catch { }
                _trayBaseIcon = null;
            }
            if (_operationCts != null)
            {
                try { _operationCts.Dispose(); } catch { }
                _operationCts = null;
            }
            foreach (Bitmap cached in _driveIconCache.Values)
            {
                try { if (cached != null) cached.Dispose(); } catch { }
            }
            _driveIconCache.Clear();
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
