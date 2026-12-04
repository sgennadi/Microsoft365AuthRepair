using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// A single accessible WinForms button style shared by Repair, Updates,
// Diagnostics and their secondary actions. No dependency on icon fonts.
internal sealed class ModernButton : Button
{
    internal enum Kind { Primary, Secondary, Destructive }
    internal Kind Role { get; }

    private bool hovered;
    private bool pressed;

    internal ModernButton(Kind role)
    {
        Role = role;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        UseVisualStyleBackColor = false;
        UseMnemonic = false;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowOnly;
        MinimumSize = new Size(110, 42);
        Margin = new Padding(0, 5, 10, 5);
        Padding = new Padding(15, 9, 15, 9);
        Cursor = Cursors.Hand;
        Font = new Font("Segoe UI Semibold", 10f, FontStyle.Bold);
        TabStop = true;
        SetPalette();
    }

    internal void SetPalette()
    {
        if (SystemInformation.HighContrast)
        {
            BackColor = SystemColors.Control;
            ForeColor = SystemColors.ControlText;
        }
        else
        {
            BackColor = Role switch
            {
                Kind.Primary => UiTheme.Positive,
                Kind.Destructive => Color.FromArgb(255, 241, 241),
                _ => Color.White
            };
            ForeColor = Role switch
            {
                Kind.Primary => Color.White,
                Kind.Destructive => Color.FromArgb(159, 41, 47),
                _ => UiTheme.Navy
            };
        }
        Invalidate();
    }

    public override Size GetPreferredSize(Size proposedSize)
    {
        var dpi = IsHandleCreated ? DeviceDpi / 96f : 1f;
        int gap = (int)Math.Round(10 * dpi);
        int horizontal = (int)Math.Round(34 * dpi);
        int vertical = (int)Math.Round(20 * dpi);
        var flags = TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;
        var t = TextRenderer.MeasureText(Text ?? "", Font, new Size(1200, 200), flags);
        int imageWidth = Image?.Width ?? 0;
        int imageHeight = Image?.Height ?? 0;
        return new Size(
            Math.Max(MinimumSize.Width, Math.Max((int)Math.Round(110 * dpi),
                t.Width + horizontal + (imageWidth > 0 ? imageWidth + gap : 0))),
            Math.Max(MinimumSize.Height, Math.Max((int)Math.Round(42 * dpi),
                Math.Max(t.Height, imageHeight) + vertical)));
    }

    private static Color Mix(Color a, Color b, float f)
    {
        f = Math.Clamp(f, 0, 1);
        return Color.FromArgb(
            (int)Math.Round(a.R + (b.R - a.R) * f),
            (int)Math.Round(a.G + (b.G - a.G) * f),
            (int)Math.Round(a.B + (b.B - a.B) * f));
    }

    // Explicit, nonoverlapping content slots. At small widths prefer
    // ellipsized text over painting it underneath an RTL icon.
    internal static (Rectangle Icon, Rectangle Text) ContentBounds(
        Size size, Size image, int measuredTextWidth, int dpi, bool rtl)
    {
        if (size.Width <= 0 || size.Height <= 0) return (Rectangle.Empty, Rectangle.Empty);
        int Scale(int n) => (int)Math.Round(n * Math.Max(96, dpi) / 96d);
        int pad = Math.Min(Scale(12), size.Width / 2);
        int available = size.Width - 2 * pad;
        int textWidth = Math.Max(0, measuredTextWidth);
        int iconWidth = image.Width > 0 && image.Height > 0 &&
            image.Width <= available && image.Height <= size.Height ? image.Width : 0;
        int gap = iconWidth > 0 && textWidth > 0 ? Scale(9) : 0;
        // In a very narrow slot preserve a readable text area rather than
        // an icon-only fragment. Normal minimum-size buttons retain icons.
        if (iconWidth > 0 && textWidth > 0 &&
            available - iconWidth - gap < Math.Min(textWidth, Scale(24)))
        {
            iconWidth = 0;
            gap = 0;
        }
        textWidth = Math.Min(textWidth, Math.Max(0, available - iconWidth - gap));
        if (textWidth == 0) gap = 0;
        int left = pad + (available - iconWidth - gap - textWidth) / 2;
        var icon = iconWidth == 0 ? Rectangle.Empty :
            new Rectangle(rtl ? left + textWidth + gap : left,
                (size.Height - image.Height) / 2, iconWidth, image.Height);
        var text = textWidth == 0 ? Rectangle.Empty :
            new Rectangle(rtl ? left : left + iconWidth + gap, 0, textWidth, size.Height);
        return (icon, text);
    }

    internal static bool ContentBoundsSelfTest()
    {
        foreach (int dpi in new[] { 96, 120, 144, 192 })
        {
            int Scale(int n) => (int)Math.Round(n * dpi / 96d);
            foreach (int width in new[] { 45, 110, 180, 340 })
            foreach (int textWidth in new[] { 0, 40, 240, 600 })
            foreach (int iconWidth in new[] { 0, 16 })
            {
                var size = new Size(Scale(width), Scale(42));
                var image = new Size(Scale(iconWidth), Scale(iconWidth));
                var ltr = ContentBounds(size, image, Scale(textWidth), dpi, false);
                var rtl = ContentBounds(size, image, Scale(textWidth), dpi, true);
                var area = new Rectangle(Point.Empty, size);
                foreach (var bounds in new[] { ltr, rtl })
                    if ((!bounds.Icon.IsEmpty && !area.Contains(bounds.Icon)) ||
                        (!bounds.Text.IsEmpty && !area.Contains(bounds.Text)) ||
                        (!bounds.Icon.IsEmpty && !bounds.Text.IsEmpty && bounds.Icon.IntersectsWith(bounds.Text)))
                        return false;
                if (ltr.Text.Width != rtl.Text.Width || ltr.Icon.Size != rtl.Icon.Size ||
                    (textWidth > 0 && ltr.Text.Width <= 0) ||
                    (width >= 110 && iconWidth > 0 && ltr.Icon.IsEmpty)) return false;
                if (!ltr.Icon.IsEmpty && !ltr.Text.IsEmpty &&
                    (ltr.Icon.Right > ltr.Text.Left || rtl.Text.Right > rtl.Icon.Left)) return false;
            }
        }
        return ContentBounds(Size.Empty, new Size(16, 16), 100, 96, true) ==
            (Rectangle.Empty, Rectangle.Empty);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        if (SystemInformation.HighContrast)
        {
            base.OnPaint(e);
            return;
        }

        var g = e.Graphics;
        // Paint the entire rectangular surface first. The old rounded owner
        // paint omitted the four corners and left black pixels on some GPUs/DPI.
        var surround = Parent?.BackColor ?? UiTheme.Canvas;
        if (surround.A != 255) surround = UiTheme.Canvas;
        g.Clear(surround);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var r = new Rectangle(1, 1, Math.Max(0, Width - 3), Math.Max(0, Height - 3));
        if (r.Width < 5 || r.Height < 5) return;
        float dpi = DeviceDpi / 96f;
        int radius = Math.Max(3, (int)Math.Round(4 * dpi)); // subtle Windows-style corners
        using var path = Rounded(r, radius);
        Color fill = BackColor;
        if (!Enabled) fill = Mix(fill, SystemColors.Control, .65f);
        else if (pressed) fill = Mix(fill, Color.Black, .14f);
        else if (hovered) fill = Mix(fill, Role == Kind.Primary ? Color.White : UiTheme.Accent, .09f);
        // A restrained embossed gradient gives the buttons depth, without
        // opaque unpainted corners or bitmap skins.
        using (var brush = new LinearGradientBrush(r,
            Mix(fill, Color.White, pressed ? .01f : .11f),
            Mix(fill, Color.Black, pressed ? .11f : .035f),
            LinearGradientMode.Vertical))
            g.FillPath(brush, path);

        var border = Role == Kind.Primary ? Mix(fill, Color.Black, .19f)
            : Role == Kind.Destructive ? Color.FromArgb(207, 148, 153)
            : Mix(UiTheme.Border, Color.Black, .15f);
        using (var pen = new Pen(border, Math.Max(1f, dpi)))
            g.DrawPath(pen, path);
        using (var highlight = new Pen(Mix(fill, Color.White, pressed ? .04f : .35f), Math.Max(1f, dpi)))
            g.DrawLine(highlight, r.Left + radius, r.Top + 2, r.Right - radius, r.Top + 2);
        using (var shade = new Pen(Mix(fill, Color.Black, pressed ? .14f : .09f), Math.Max(1f, dpi)))
            g.DrawLine(shade, r.Left + radius, r.Bottom - 2, r.Right - radius, r.Bottom - 2);

        var text = Text ?? string.Empty;
        bool rtl = RightToLeft == RightToLeft.Yes;
        var measureFlags = TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;
        int measuredWidth = text.Length == 0 ? 0 :
            TextRenderer.MeasureText(g, text, Font, new Size(int.MaxValue, int.MaxValue), measureFlags).Width;
        var bounds = ContentBounds(ClientSize, Image?.Size ?? Size.Empty, measuredWidth, DeviceDpi, rtl);
        if (Image is not null && !bounds.Icon.IsEmpty)
            g.DrawImage(Image, bounds.Icon);

        var flags = measureFlags | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis;
        if (rtl) flags |= TextFormatFlags.RightToLeft | TextFormatFlags.Right;
        var fg = Enabled ? ForeColor : Mix(ForeColor, fill, .50f);
        if (!bounds.Text.IsEmpty)
            TextRenderer.DrawText(g, text, Font, bounds.Text, fg, flags);

        if (Focused && ShowFocusCues)
        {
            var focus = Rectangle.Inflate(r, -(int)Math.Round(4 * dpi), -(int)Math.Round(4 * dpi));
            ControlPaint.DrawFocusRectangle(g, focus, ForeColor, fill);
        }
    }

    private static GraphicsPath Rounded(Rectangle r, int radius)
    {
        int d = Math.Min(radius * 2, Math.Min(r.Width, r.Height));
        var p = new GraphicsPath();
        p.AddArc(r.Left, r.Top, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Top, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddArc(r.Left, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }

    protected override void OnMouseEnter(EventArgs e) { hovered = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hovered = false; pressed = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs e) { pressed = e.Button == MouseButtons.Left; Invalidate(); base.OnMouseDown(e); }
    protected override void OnMouseUp(MouseEventArgs e) { pressed = false; Invalidate(); base.OnMouseUp(e); }
    protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
    protected override void OnLostFocus(EventArgs e) { pressed = false; Invalidate(); base.OnLostFocus(e); }
    protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
    protected override void OnTextChanged(EventArgs e) { base.OnTextChanged(e); PerformLayout(); Invalidate(); }
    protected override void OnDpiChangedAfterParent(EventArgs e) { base.OnDpiChangedAfterParent(e); PerformLayout(); Invalidate(); }
}
