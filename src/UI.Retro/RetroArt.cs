using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

namespace OpenPER.UI.Retro
{
    internal enum RetroIconKind
    {
        HardDrive,
        RemovableUsb,
        OpticalDisc,
        Folder,
        Workstation,
        HelpBadge
    }

    internal static class RetroArt
    {
        public static Bitmap LoadOfficialLogo()
        {
            try
            {
                Assembly asm = typeof(RetroArt).Assembly;
                using (Stream s = asm.GetManifestResourceStream("OpenPER.UI.Retro.OPERlogo.png"))
                {
                    if (s != null)
                    {
                        using (Image img = Image.FromStream(s))
                            return new Bitmap(img);
                    }
                }
            }
            catch
            {
            }

            try
            {
                string diskPath = Path.Combine(AppContext.BaseDirectory, "OPERlogo.png");
                if (File.Exists(diskPath))
                {
                    using (Image img = Image.FromFile(diskPath))
                        return new Bitmap(img);
                }
            }
            catch
            {
            }
            return null;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static Icon LoadWindowIcon()
        {
            try
            {
                Assembly asm = typeof(RetroArt).Assembly;
                using (Stream s = asm.GetManifestResourceStream("OpenPER.UI.Retro.app.ico"))
                {
                    if (s != null)
                        return new Icon(s);
                }
            }
            catch
            {
            }
            return null;
        }

        public static Icon[] CreateTrayAnimationFrames(int size = 32)
        {
            const int frameCount = 8;
            Icon[] frames = new Icon[frameCount];
            Bitmap logo = LoadOfficialLogo();
            Rectangle? crop = logo != null ? FindOpaqueBounds(logo) : (Rectangle?)null;

            try
            {
                for (int i = 0; i < frameCount; i++)
                {
                    using (Bitmap bmp = new Bitmap(size, size, PixelFormat.Format32bppArgb))
                    {
                        using (Graphics g = Graphics.FromImage(bmp))
                        {
                            g.SmoothingMode = SmoothingMode.AntiAlias;
                            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                            g.Clear(Color.Transparent);

                            DrawTrayBaseLogo(g, logo, crop, size, grayscale: false);

                            // Barrido circular rotatorio estilo radar sobre el marco del icono
                            float angle = i * (360f / frameCount) - 90f;
                            RectangleF arcRect = new RectangleF(1.5f, 1.5f, size - 3f, size - 3f);
                            using (Pen trackPen = new Pen(Color.FromArgb(110, 220, 35, 35), 2.0f))
                                g.DrawEllipse(trackPen, arcRect);
                            using (Pen sweepPen = new Pen(Color.FromArgb(245, 255, 220, 90), 2.8f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                                g.DrawArc(sweepPen, arcRect, angle, 95f);

                            // LED verde pulsante en esquina inferior derecha (monitor activo)
                            float pulse = (i % 4 == 0 || i % 4 == 1) ? 8.5f : 7.0f;
                            float ledX = size - pulse - 1f;
                            float ledY = size - pulse - 1f;
                            using (SolidBrush led = new SolidBrush(Color.FromArgb(32, 200, 82)))
                                g.FillEllipse(led, ledX, ledY, pulse, pulse);
                            using (Pen ledBorder = new Pen(Color.White, 1.2f))
                                g.DrawEllipse(ledBorder, ledX, ledY, pulse, pulse);
                        }
                        frames[i] = CloneBitmapToIcon(bmp);
                    }
                }
            }
            finally
            {
                if (logo != null) logo.Dispose();
            }
            return frames;
        }

        public static Icon CreateTrayPausedIcon(int size = 32)
        {
            Bitmap logo = LoadOfficialLogo();
            Rectangle? crop = logo != null ? FindOpaqueBounds(logo) : (Rectangle?)null;
            try
            {
                using (Bitmap bmp = new Bitmap(size, size, PixelFormat.Format32bppArgb))
                {
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.SmoothingMode = SmoothingMode.AntiAlias;
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        g.Clear(Color.Transparent);

                        DrawTrayBaseLogo(g, logo, crop, size, grayscale: true);

                        float led = 8.0f;
                        float ledX = size - led - 1f;
                        float ledY = size - led - 1f;
                        using (SolidBrush grayDot = new SolidBrush(Color.FromArgb(145, 145, 152)))
                            g.FillEllipse(grayDot, ledX, ledY, led, led);
                        using (Pen ledBorder = new Pen(Color.White, 1.2f))
                            g.DrawEllipse(ledBorder, ledX, ledY, led, led);
                    }
                    return CloneBitmapToIcon(bmp);
                }
            }
            finally
            {
                if (logo != null) logo.Dispose();
            }
        }

        private static void DrawTrayBaseLogo(Graphics g, Bitmap logo, Rectangle? crop, int size, bool grayscale)
        {
            if (logo != null && crop.HasValue)
            {
                Rectangle c = crop.Value;
                float pad = 2.5f;
                float avail = size - pad * 2f;
                float scale = Math.Min(avail / c.Width, avail / c.Height);
                float w = c.Width * scale;
                float h = c.Height * scale;
                float x = (size - w) * 0.5f;
                float y = (size - h) * 0.5f;
                PointF[] dest = { new PointF(x, y), new PointF(x + w, y), new PointF(x, y + h) };

                if (grayscale)
                {
                    ColorMatrix cm = new ColorMatrix(new[]
                    {
                        new[] { 0.30f, 0.30f, 0.30f, 0f, 0f },
                        new[] { 0.59f, 0.59f, 0.59f, 0f, 0f },
                        new[] { 0.11f, 0.11f, 0.11f, 0f, 0f },
                        new[] { 0f,    0f,    0f,    0.85f, 0f },
                        new[] { 0f,    0f,    0f,    0f, 1f }
                    });
                    using (ImageAttributes attrs = new ImageAttributes())
                    {
                        attrs.SetColorMatrix(cm);
                        g.DrawImage(logo, dest, c, GraphicsUnit.Pixel, attrs);
                    }
                }
                else
                {
                    g.DrawImage(logo, dest, c, GraphicsUnit.Pixel);
                }
                return;
            }

            using (SolidBrush fallback = new SolidBrush(grayscale ? Color.Gray : Color.FromArgb(196, 20, 20)))
                g.FillRectangle(fallback, 4, 4, size - 8, size - 8);
        }

        private static Icon CloneBitmapToIcon(Bitmap bmp)
        {
            IntPtr hIcon = bmp.GetHicon();
            try
            {
                using (Icon temp = Icon.FromHandle(hIcon))
                    return (Icon)temp.Clone();
            }
            finally
            {
                DestroyIcon(hIcon);
            }
        }

        public static Bitmap CreateDriveBitmap(RetroIconKind kind, int size = 36)
        {
            Bitmap bmp = new Bitmap(size, size);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                switch (kind)
                {
                    case RetroIconKind.HardDrive:
                        DrawHardDrive(g, size);
                        break;
                    case RetroIconKind.RemovableUsb:
                        DrawUsbDrive(g, size);
                        break;
                    case RetroIconKind.OpticalDisc:
                        DrawOpticalDisc(g, size);
                        break;
                    case RetroIconKind.Folder:
                        DrawFolder(g, size);
                        break;
                    case RetroIconKind.Workstation:
                        DrawWorkstation(g, size);
                        break;
                    case RetroIconKind.HelpBadge:
                        DrawHelpBadge(g, size);
                        break;
                }
            }
            return bmp;
        }

        private static void DrawHardDrive(Graphics g, int s)
        {
            float pad = s * 0.08f;
            float w = s - pad * 2;
            float h = s * 0.44f;
            float y = s * 0.30f;

            // Sombra
            using (SolidBrush sh = new SolidBrush(Color.FromArgb(45, 0, 0, 0)))
                g.FillRectangle(sh, pad + 2, y + 3, w, h);

            // Tapa superior 3D perspectiva
            PointF[] topPoly =
            {
                new PointF(pad + 5, y - 6),
                new PointF(pad + w - 2, y - 6),
                new PointF(pad + w, y),
                new PointF(pad, y)
            };
            using (LinearGradientBrush topBrush = new LinearGradientBrush(
                new RectangleF(pad, y - 7, w, 8),
                Color.FromArgb(245, 245, 248), Color.FromArgb(205, 210, 218), LinearGradientMode.Vertical))
            {
                g.FillPolygon(topBrush, topPoly);
            }
            using (Pen border = new Pen(Color.FromArgb(110, 118, 128), 1f))
                g.DrawPolygon(border, topPoly);

            // Frontal metálico
            RectangleF front = new RectangleF(pad, y, w, h);
            using (LinearGradientBrush body = new LinearGradientBrush(
                front, Color.FromArgb(228, 232, 238), Color.FromArgb(172, 178, 188), LinearGradientMode.Vertical))
            {
                g.FillRectangle(body, front);
            }
            using (Pen border = new Pen(Color.FromArgb(95, 102, 112), 1f))
                g.DrawRectangle(border, front.X, front.Y, front.Width, front.Height);

            // Ranura y LED verde/azul estilo PER 2011
            using (SolidBrush slot = new SolidBrush(Color.FromArgb(80, 88, 96)))
                g.FillRectangle(slot, front.X + 4, front.Y + front.Height * 0.35f, front.Width * 0.55f, 3f);
            using (SolidBrush led = new SolidBrush(Color.FromArgb(40, 165, 90)))
                g.FillEllipse(led, front.Right - 8, front.Y + front.Height * 0.32f, 4f, 4f);
        }

        private static void DrawUsbDrive(Graphics g, int s)
        {
            // Disquete / Unidad extraíble USB estilo retro con acento azul
            float w = s * 0.62f;
            float h = s * 0.64f;
            float x = (s - w) * 0.5f;
            float y = s * 0.16f;

            using (SolidBrush sh = new SolidBrush(Color.FromArgb(45, 0, 0, 0)))
                g.FillRectangle(sh, x + 2, y + 2, w, h);

            RectangleF body = new RectangleF(x, y, w, h);
            using (LinearGradientBrush bg = new LinearGradientBrush(
                body, Color.FromArgb(65, 115, 200), Color.FromArgb(35, 72, 150), LinearGradientMode.Vertical))
            {
                g.FillRectangle(bg, body);
            }
            using (Pen pen = new Pen(Color.FromArgb(25, 50, 110), 1f))
                g.DrawRectangle(pen, body.X, body.Y, body.Width, body.Height);

            // Placa metálica superior
            RectangleF metal = new RectangleF(x + w * 0.22f, y + 1, w * 0.56f, h * 0.34f);
            using (SolidBrush mb = new SolidBrush(Color.FromArgb(225, 230, 235)))
                g.FillRectangle(mb, metal);
            using (SolidBrush slot = new SolidBrush(Color.FromArgb(70, 80, 95)))
                g.FillRectangle(slot, metal.X + metal.Width * 0.55f, metal.Y + 2, 3f, metal.Height - 4);

            // Etiqueta blanca inferior
            RectangleF label = new RectangleF(x + 3, y + h * 0.52f, w - 6, h * 0.42f);
            using (SolidBrush wb = new SolidBrush(Color.White))
                g.FillRectangle(wb, label);
            using (Pen rp = new Pen(Color.FromArgb(185, 30, 30), 1.5f))
                g.DrawLine(rp, label.X + 2, label.Y + 4, label.Right - 2, label.Y + 4);
        }

        private static void DrawOpticalDisc(Graphics g, int s)
        {
            float cx = s * 0.5f;
            float cy = s * 0.48f;
            float r = s * 0.38f;
            RectangleF disc = new RectangleF(cx - r, cy - r, r * 2, r * 2);

            using (LinearGradientBrush silver = new LinearGradientBrush(
                disc, Color.FromArgb(245, 248, 255), Color.FromArgb(175, 195, 225), LinearGradientMode.ForwardDiagonal))
            {
                g.FillEllipse(silver, disc);
            }
            // Reflejo arcoíris sutil
            using (Pen irid = new Pen(Color.FromArgb(110, 140, 210, 255), 3f))
                g.DrawArc(irid, disc.X + 3, disc.Y + 3, disc.Width - 6, disc.Height - 6, 200, 65);
            using (Pen irid2 = new Pen(Color.FromArgb(110, 255, 185, 210), 3f))
                g.DrawArc(irid2, disc.X + 3, disc.Y + 3, disc.Width - 6, disc.Height - 6, 25, 65);

            using (Pen edge = new Pen(Color.FromArgb(120, 130, 145), 1f))
                g.DrawEllipse(edge, disc);

            // Anillo central
            float ir = r * 0.34f;
            using (SolidBrush ring = new SolidBrush(Color.FromArgb(230, 234, 240)))
                g.FillEllipse(ring, cx - ir, cy - ir, ir * 2, ir * 2);
            float hr = r * 0.16f;
            using (SolidBrush hole = new SolidBrush(Color.White))
                g.FillEllipse(hole, cx - hr, cy - hr, hr * 2, hr * 2);
            using (Pen inner = new Pen(Color.FromArgb(130, 140, 155), 1f))
                g.DrawEllipse(inner, cx - hr, cy - hr, hr * 2, hr * 2);
        }

        private static void DrawFolder(Graphics g, int s)
        {
            float x = s * 0.12f;
            float y = s * 0.20f;
            float w = s * 0.76f;
            float h = s * 0.56f;

            // Pestaña trasera
            RectangleF tab = new RectangleF(x, y, w * 0.42f, h * 0.24f);
            using (SolidBrush tb = new SolidBrush(Color.FromArgb(228, 178, 52)))
                g.FillRectangle(tb, tab);
            RectangleF back = new RectangleF(x, y + h * 0.14f, w, h * 0.86f);
            using (LinearGradientBrush fb = new LinearGradientBrush(
                back, Color.FromArgb(255, 224, 118), Color.FromArgb(226, 168, 42), LinearGradientMode.Vertical))
            {
                g.FillRectangle(fb, back);
            }
            using (Pen pen = new Pen(Color.FromArgb(170, 120, 28), 1f))
            {
                g.DrawRectangle(pen, back.X, back.Y, back.Width, back.Height);
                g.DrawLine(pen, tab.X, tab.Y, tab.Right, tab.Y);
                g.DrawLine(pen, tab.X, tab.Y, tab.X, back.Y);
                g.DrawLine(pen, tab.Right, tab.Y, tab.Right, back.Y);
            }
        }

        private static void DrawWorkstation(Graphics g, int s)
        {
            // Monitor + torre CPU estilo Windows clásico para el cuadro Explorar
            RectangleF tower = new RectangleF(s * 0.62f, s * 0.22f, s * 0.28f, s * 0.62f);
            using (LinearGradientBrush tb = new LinearGradientBrush(
                tower, Color.FromArgb(236, 236, 240), Color.FromArgb(175, 180, 188), LinearGradientMode.Horizontal))
            {
                g.FillRectangle(tb, tower);
            }
            using (Pen p = new Pen(Color.FromArgb(95, 100, 110), 1f))
                g.DrawRectangle(p, tower.X, tower.Y, tower.Width, tower.Height);

            RectangleF mon = new RectangleF(s * 0.08f, s * 0.16f, s * 0.62f, s * 0.50f);
            using (SolidBrush frame = new SolidBrush(Color.FromArgb(220, 224, 230)))
                g.FillRectangle(frame, mon);
            using (Pen mp = new Pen(Color.FromArgb(80, 90, 105), 1.2f))
                g.DrawRectangle(mp, mon.X, mon.Y, mon.Width, mon.Height);

            RectangleF screen = new RectangleF(mon.X + 3, mon.Y + 3, mon.Width - 6, mon.Height - 6);
            using (LinearGradientBrush scr = new LinearGradientBrush(
                screen, Color.FromArgb(46, 126, 225), Color.FromArgb(18, 68, 165), LinearGradientMode.ForwardDiagonal))
            {
                g.FillRectangle(scr, screen);
            }

            // Base del monitor
            using (SolidBrush stand = new SolidBrush(Color.FromArgb(150, 156, 166)))
                g.FillRectangle(stand, s * 0.28f, mon.Bottom, s * 0.22f, s * 0.12f);
        }

        private static void DrawHelpBadge(Graphics g, int s)
        {
            RectangleF r = new RectangleF(2, 2, s - 4, s - 4);
            using (LinearGradientBrush b = new LinearGradientBrush(
                r, Color.FromArgb(72, 152, 245), Color.FromArgb(22, 78, 168), LinearGradientMode.Vertical))
            {
                g.FillEllipse(b, r);
            }
            using (Pen p = new Pen(Color.White, 1.4f))
                g.DrawEllipse(p, r);
            using (Font f = new Font("Tahoma", s * 0.50f, FontStyle.Bold))
            using (StringFormat sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
            {
                g.DrawString("?", f, Brushes.White, r, sf);
            }
        }

        private static readonly object LookAndFeelLock = new object();
        private static Bitmap _cachedLookAndFeel;
        private static bool _lookAndFeelAttempted;

        public static Bitmap GetLookAndFeelBitmap()
        {
            if (_lookAndFeelAttempted) return _cachedLookAndFeel;
            lock (LookAndFeelLock)
            {
                if (_lookAndFeelAttempted) return _cachedLookAndFeel;
                _lookAndFeelAttempted = true;
                Bitmap raw = LoadRawLookAndFeel();
                if (raw == null) return null;
                try
                {
                    _cachedLookAndFeel = CropAndScaleLookAndFeel(raw, 960);
                }
                finally
                {
                    raw.Dispose();
                }
                return _cachedLookAndFeel;
            }
        }

        private static Bitmap LoadRawLookAndFeel()
        {
            try
            {
                Assembly asm = typeof(RetroArt).Assembly;
                using (Stream s = asm.GetManifestResourceStream("OpenPER.UI.Retro.lookandfeel.png"))
                {
                    if (s != null)
                    {
                        using (Image img = Image.FromStream(s))
                            return new Bitmap(img);
                    }
                }
            }
            catch
            {
            }

            try
            {
                string diskPath = Path.Combine(AppContext.BaseDirectory, "lookandfeel.png");
                if (File.Exists(diskPath))
                {
                    using (Image img = Image.FromFile(diskPath))
                        return new Bitmap(img);
                }
            }
            catch
            {
            }
            return null;
        }

        private static Bitmap CropAndScaleLookAndFeel(Bitmap src, int maxHeight)
        {
            Rectangle crop = FindOpaqueBounds(src);
            int targetH = Math.Min(crop.Height, maxHeight);
            int targetW = Math.Max(1, (int)Math.Round(crop.Width * (targetH / (double)crop.Height)));
            Bitmap result = new Bitmap(targetW, targetH, PixelFormat.Format32bppArgb);
            using (Graphics g = Graphics.FromImage(result))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.Clear(Color.Transparent);
                g.DrawImage(src, new Rectangle(0, 0, targetW, targetH), crop, GraphicsUnit.Pixel);
            }
            return result;
        }

        private static Rectangle FindOpaqueBounds(Bitmap bmp)
        {
            int w = bmp.Width;
            int h = bmp.Height;
            BitmapData data = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            try
            {
                int stride = data.Stride;
                byte[] bytes = new byte[stride * h];
                System.Runtime.InteropServices.Marshal.Copy(data.Scan0, bytes, 0, bytes.Length);

                int minX = w, minY = h, maxX = -1, maxY = -1;
                for (int y = 0; y < h; y++)
                {
                    int row = y * stride;
                    for (int x = 0; x < w; x++)
                    {
                        if (bytes[row + x * 4 + 3] > 8)
                        {
                            if (x < minX) minX = x;
                            if (x > maxX) maxX = x;
                            if (y < minY) minY = y;
                            if (y > maxY) maxY = y;
                        }
                    }
                }
                if (maxX < minX || maxY < minY) return new Rectangle(0, 0, w, h);
                return Rectangle.FromLTRB(minX, minY, maxX + 1, maxY + 1);
            }
            finally
            {
                bmp.UnlockBits(data);
            }
        }

        public static void DrawLookAndFeelWatermark(Graphics g, RectangleF destRect, float opacity = 0.26f)
        {
            Bitmap bmp = GetLookAndFeelBitmap();
            if (bmp == null || destRect.Width <= 1f || destRect.Height <= 1f) return;

            InterpolationMode prevInterp = g.InterpolationMode;
            PixelOffsetMode prevOffset = g.PixelOffsetMode;
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;

            ColorMatrix matrix = new ColorMatrix { Matrix33 = opacity };
            using (ImageAttributes attrs = new ImageAttributes())
            {
                attrs.SetColorMatrix(matrix, ColorMatrixFlag.Default, ColorAdjustType.Bitmap);
                PointF[] destPoints =
                {
                    new PointF(destRect.Left, destRect.Top),
                    new PointF(destRect.Right, destRect.Top),
                    new PointF(destRect.Left, destRect.Bottom)
                };
                g.DrawImage(bmp, destPoints, new RectangleF(0, 0, bmp.Width, bmp.Height), GraphicsUnit.Pixel, attrs);
            }

            g.InterpolationMode = prevInterp;
            g.PixelOffsetMode = prevOffset;
        }

        public static void DrawInspectorWatermark(Graphics g, Rectangle bounds)
        {
            Bitmap bmp = GetLookAndFeelBitmap();
            if (bmp != null)
            {
                if (bounds.Width < 120 || bounds.Height < 120) return;
                float drawH = Math.Min(bounds.Height - 4f, 320f);
                float drawW = drawH * ((float)bmp.Width / bmp.Height);
                DrawLookAndFeelWatermark(g, new RectangleF(bounds.Right - drawW - 8f, bounds.Bottom - drawH - 2f, drawW, drawH));
                return;
            }
            if (bounds.Width < 120 || bounds.Height < 140) return;
            DrawInspectorCore(g, bounds.Right - 142f, bounds.Bottom - 165f, 1.0f, sketchMode: false);
        }

        public static void DrawInspectorPortrait(Graphics g, Rectangle bounds)
        {
            if (bounds.Width < 70 || bounds.Height < 70) return;
            float scale = Math.Min(bounds.Width / 118f, bounds.Height / 120f);
            if (scale > 1.15f) scale = 1.15f;
            float drawW = 114f * scale;
            float drawH = 116f * scale;
            DrawInspectorCore(g, bounds.Right - drawW - 2f, bounds.Bottom - drawH, scale, sketchMode: true);
        }

        private static void DrawInspectorCore(Graphics g, float x, float y, float s, bool sketchMode)
        {
            int coatTopA = sketchMode ? 225 : 52;
            int coatBotA = sketchMode ? 190 : 18;
            int lineA = sketchMode ? 210 : 0;
            Color coatTop = sketchMode ? Color.FromArgb(coatTopA, 232, 232, 236) : Color.FromArgb(coatTopA, 212, 200, 174);
            Color coatBot = sketchMode ? Color.FromArgb(coatBotA, 205, 205, 212) : Color.FromArgb(coatBotA, 212, 200, 174);

            using (GraphicsPath coat = new GraphicsPath())
            {
                coat.AddPolygon(new[]
                {
                    new PointF(x + 36 * s, y + 36 * s),
                    new PointF(x + 76 * s, y + 36 * s),
                    new PointF(x + 104 * s, y + 114 * s),
                    new PointF(x + 10 * s, y + 114 * s)
                });
                using (LinearGradientBrush coatBrush = new LinearGradientBrush(
                    new RectangleF(x + 8 * s, y + 34 * s, 98 * s, 82 * s),
                    coatTop, coatBot, LinearGradientMode.Vertical))
                {
                    g.FillPath(coatBrush, coat);
                }
                if (lineA > 0)
                {
                    using (Pen ink = new Pen(Color.FromArgb(lineA, 78, 78, 86), 1.4f))
                    {
                        g.DrawPath(ink, coat);
                        // Solapas de gabardina estilo PER Antivirus
                        g.DrawLine(ink, x + 42 * s, y + 38 * s, x + 54 * s, y + 64 * s);
                        g.DrawLine(ink, x + 70 * s, y + 38 * s, x + 58 * s, y + 64 * s);
                    }
                }
            }

            // Cabeza
            RectangleF head = new RectangleF(x + 41 * s, y + 15 * s, 28 * s, 28 * s);
            using (SolidBrush skin = new SolidBrush(sketchMode ? Color.FromArgb(245, 240, 235) : Color.FromArgb(46, 205, 185, 165)))
                g.FillEllipse(skin, head);
            if (lineA > 0)
            {
                using (Pen ink = new Pen(Color.FromArgb(lineA, 78, 78, 86), 1.2f))
                    g.DrawEllipse(ink, head);
            }

            // Sombrero clásico de ala ancha
            using (SolidBrush hat = new SolidBrush(sketchMode ? Color.FromArgb(215, 215, 222) : Color.FromArgb(58, 185, 170, 145)))
            {
                g.FillEllipse(hat, x + 28 * s, y + 14 * s, 54 * s, 10 * s);
                g.FillRectangle(hat, x + 40 * s, y + 2 * s, 30 * s, 14 * s);
            }
            if (lineA > 0)
            {
                using (Pen ink = new Pen(Color.FromArgb(lineA, 72, 72, 80), 1.3f))
                {
                    g.DrawEllipse(ink, x + 28 * s, y + 14 * s, 54 * s, 10 * s);
                    g.DrawRectangle(ink, x + 40 * s, y + 2 * s, 30 * s, 14 * s);
                }
            }

            // Gafas oscuras
            using (SolidBrush glasses = new SolidBrush(sketchMode ? Color.FromArgb(225, 55, 55, 62) : Color.FromArgb(65, 70, 70, 75)))
            {
                g.FillRectangle(glasses, x + 44 * s, y + 24 * s, 10 * s, 4.5f * s);
                g.FillRectangle(glasses, x + 56 * s, y + 24 * s, 10 * s, 4.5f * s);
            }

            // Mano + lupa al frente (idéntico al encuadre inferior derecho de PER)
            RectangleF glass = new RectangleF(x + 26 * s, y + 58 * s, 34 * s, 34 * s);
            using (SolidBrush lens = new SolidBrush(sketchMode ? Color.FromArgb(235, 244, 252, 255) : Color.FromArgb(35, 180, 215, 245)))
                g.FillEllipse(lens, glass);
            using (Pen rim = new Pen(sketchMode ? Color.FromArgb(235, 70, 70, 78) : Color.FromArgb(70, 155, 162, 170), 3.2f * s))
                g.DrawEllipse(rim, glass);
            using (Pen innerRim = new Pen(Color.FromArgb(sketchMode ? 150 : 30, 255, 255, 255), 1.4f * s))
                g.DrawArc(innerRim, glass.X + 4 * s, glass.Y + 4 * s, glass.Width - 8 * s, glass.Height - 8 * s, 200, 85);
            using (Pen handle = new Pen(sketchMode ? Color.FromArgb(220, 75, 75, 82) : Color.FromArgb(60, 150, 150, 155), 4f * s))
                g.DrawLine(handle, glass.Right - 4 * s, glass.Bottom - 4 * s, x + 68 * s, y + 104 * s);
        }

        public static void DrawVerticalCrimsonBanner(Graphics g, Rectangle bounds, string text)
        {
            if (bounds.Width <= 4 || bounds.Height <= 20) return;

            int radius = Math.Min(18, Math.Max(6, bounds.Width / 4));
            using (GraphicsPath path = new GraphicsPath())
            {
                path.AddLine(bounds.Left, bounds.Top, bounds.Right, bounds.Top);
                path.AddLine(bounds.Right, bounds.Top, bounds.Right, bounds.Bottom - radius);
                path.AddArc(bounds.Right - radius * 2, bounds.Bottom - radius * 2, radius * 2, radius * 2, 0, 90);
                path.AddLine(bounds.Right - radius, bounds.Bottom, bounds.Left, bounds.Bottom);
                path.CloseFigure();

                using (LinearGradientBrush grad = new LinearGradientBrush(
                    bounds, Color.FromArgb(145, 10, 10), Color.FromArgb(72, 0, 0), LinearGradientMode.Vertical))
                {
                    g.FillPath(grad, path);
                }

                // Patrón geométrico sutil similar al fondo del banner izquierdo de PER
                g.SetClip(path);
                using (Pen hatch = new Pen(Color.FromArgb(36, 0, 0, 0), 3f))
                {
                    for (int offset = -bounds.Height; offset < bounds.Width + bounds.Height; offset += 18)
                    {
                        g.DrawLine(hatch, bounds.Left + offset, bounds.Top, bounds.Left + offset - bounds.Height, bounds.Bottom);
                        g.DrawLine(hatch, bounds.Left + offset, bounds.Top, bounds.Left + offset + bounds.Height, bounds.Bottom);
                    }
                }
                g.ResetClip();

                using (Pen border = new Pen(Color.FromArgb(110, 12, 12), 1.2f))
                    g.DrawPath(border, path);
            }

            // Texto vertical rotado -90 grados en una sola línea nítida
            var state = g.Save();
            g.TranslateTransform(bounds.Left + bounds.Width * 0.5f, bounds.Top + bounds.Height * 0.5f);
            g.RotateTransform(-90f);

            float maxLen = Math.Max(40f, bounds.Height * 0.90f);
            float maxThick = Math.Max(20f, bounds.Width * 0.78f);
            float fontSize = Math.Min(21f, Math.Max(11f, maxThick * 0.42f));
            Font chosen = null;
            for (float sz = fontSize; sz >= 10f; sz -= 0.5f)
            {
                Font cand = new Font("Trebuchet MS", sz, FontStyle.Bold);
                SizeF measured = g.MeasureString(text, cand);
                if (measured.Width <= maxLen && measured.Height <= maxThick)
                {
                    chosen = cand;
                    break;
                }
                cand.Dispose();
            }
            if (chosen == null) chosen = new Font("Trebuchet MS", 10f, FontStyle.Bold);

            using (chosen)
            using (StringFormat sf = new StringFormat
            {
                Alignment = StringAlignment.Center,
                LineAlignment = StringAlignment.Center,
                FormatFlags = StringFormatFlags.NoWrap
            })
            {
                RectangleF textRect = new RectangleF(-bounds.Height * 0.48f, -bounds.Width * 0.48f, bounds.Height * 0.96f, bounds.Width * 0.96f);
                using (SolidBrush shadow = new SolidBrush(Color.FromArgb(110, 0, 0, 0)))
                    g.DrawString(text, chosen, shadow, new RectangleF(textRect.X + 1.5f, textRect.Y + 1.5f, textRect.Width, textRect.Height), sf);
                g.DrawString(text, chosen, Brushes.White, textRect, sf);
            }
            g.Restore(state);
        }

        public static RetroIconKind ClassifyDrive(DriveInfo drive)
        {
            if (drive == null) return RetroIconKind.HardDrive;
            switch (drive.DriveType)
            {
                case DriveType.Removable:
                    return RetroIconKind.RemovableUsb;
                case DriveType.CDRom:
                    return RetroIconKind.OpticalDisc;
                default:
                    return RetroIconKind.HardDrive;
            }
        }
    }
}
