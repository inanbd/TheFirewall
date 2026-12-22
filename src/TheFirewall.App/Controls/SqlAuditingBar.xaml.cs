using System.Windows.Controls;

namespace TheFirewall.App.Controls;

/// <summary>Shows a <see cref="ViewModels.SqlAuditingHint"/>; takes no room when there is nothing to say.</summary>
public partial class SqlAuditingBar : UserControl
{
    public SqlAuditingBar()
    {
        InitializeComponent();
    }
}
