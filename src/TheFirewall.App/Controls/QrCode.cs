using System.Windows;
using System.Windows.Media;
using QRCoder;

namespace TheFirewall.App.Controls;

/// <summary>Draws a QR code as a vector image (dark modules on white, with the usual quiet zone).</summary>
public static class QrCode
{
    public static DrawingImage Render(string text)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(text, QRCodeGenerator.ECCLevel.M);
        var matrix = data.ModuleMatrix;
        int size = matrix.Count;

        var modules = new StreamGeometry();
        using (var context = modules.Open())
        {
            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    if (!matrix[y][x])
                    {
                        continue;
                    }

                    context.BeginFigure(new Point(x, y), isFilled: true, isClosed: true);
                    context.PolyLineTo([new Point(x + 1, y), new Point(x + 1, y + 1), new Point(x, y + 1)], isStroked: false, isSmoothJoin: false);
                }
            }
        }

        modules.Freeze();
        var drawing = new DrawingGroup();
        drawing.Children.Add(new GeometryDrawing(Brushes.White, null, new RectangleGeometry(new Rect(0, 0, size, size))));
        drawing.Children.Add(new GeometryDrawing(Brushes.Black, null, modules));
        drawing.Freeze();
        var image = new DrawingImage(drawing);
        image.Freeze();
        return image;
    }
}
