using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using TheFirewall.App.Converters;
using TheFirewall.App.Services;
using TheFirewall.App.Views.Dialogs;
using TheFirewall.Core.Security;

namespace TheFirewall.App.ViewModels;

/// <summary>One line of the security checklist.</summary>
public sealed partial class SecurityCheckItem(SecurityCheck check, SecurityViewModel owner) : ObservableObject
{
    public SecurityCheck Check { get; } = check;

    public string Title => Check.Title;

    public string Finding => Check.Finding;

    public string Advice => Check.Advice;

    public SecurityCheckState State => Check.State;

    public bool IsFailed => Check.State == SecurityCheckState.Failed;

    public string SeverityText => Check.Severity switch
    {
        SecuritySeverity.High => "High",
        SecuritySeverity.Medium => "Medium",
        _ => "Low",
    };

    public string StateGlyph => Check.State switch
    {
        SecurityCheckState.Passed => "",
        SecurityCheckState.Failed => "",
        SecurityCheckState.NotApplicable => "",
        _ => "",
    };

    public string? FixLabel => Check.Fix?.Label;

    public bool IsRisky => Check.Fix?.IsRisky == true;

    [RelayCommand]
    private Task FixAsync() => owner.FixAsync(this);
}

public sealed partial class SecurityViewModel(AppServices services) : PageViewModel(services)
{
    public override string Key => "security";

    public override string Title => "Security checklist";

    public override string Glyph => "";

    public ObservableCollection<SecurityCheckItem> Issues { get; } = [];

    public ObservableCollection<SecurityCheckItem> Passed { get; } = [];

    public ObservableCollection<SecurityCheckItem> Other { get; } = [];

    [ObservableProperty]
    public partial SecurityReport? Report { get; set; }

    [ObservableProperty]
    public partial bool IsChecking { get; set; }

    [ObservableProperty]
    public partial string? LastMessage { get; set; }

    public int Score => Report?.Score ?? 0;

    public string ScoreText => Report is null ? "–" : Report.Score.ToString(System.Globalization.CultureInfo.CurrentCulture);

    public string SummaryText => Report is null
        ? "Checking…"
        : Report.Issues == 0
            ? "No issues found. This computer follows every recommendation on the list."
            : $"{Report.Issues} {(Report.Issues == 1 ? "issue" : "issues")} to look at. Each one has a button that fixes it.";

    public string CheckedText => Report is null ? string.Empty : "Checked " + RelativeTimeConverter.Format(Report.CheckedUtc);

    /// <summary>Score band for the colour: 0 good (80+), 1 fair (50–79), 2 poor.</summary>
    public int ScoreBand => Score >= 80 ? 0 : Score >= 50 ? 1 : 2;

    partial void OnReportChanged(SecurityReport? value)
    {
        OnPropertyChanged(nameof(Score));
        OnPropertyChanged(nameof(ScoreText));
        OnPropertyChanged(nameof(SummaryText));
        OnPropertyChanged(nameof(CheckedText));
        OnPropertyChanged(nameof(ScoreBand));
        Issues.Clear();
        Passed.Clear();
        Other.Clear();
        foreach (var check in (value?.Checks ?? []).OrderByDescending(c => c.Severity))
        {
            var item = new SecurityCheckItem(check, this);
            (check.State switch
            {
                SecurityCheckState.Failed => Issues,
                SecurityCheckState.Passed => Passed,
                _ => Other,
            }).Add(item);
        }
    }

    protected override async Task LoadAsync()
    {
        IsChecking = Report is null;
        try
        {
            Report = await Client.GetSecurityReportAsync(refresh: false);
        }
        finally
        {
            IsChecking = false;
        }
    }

    [RelayCommand]
    private async Task CheckAgainAsync()
    {
        IsChecking = true;
        LastMessage = null;
        try
        {
            Report = await Client.GetSecurityReportAsync(refresh: true);
        }
        catch (Exception ex)
        {
            UiDialogs.HandleError(ex, "The checklist could not be updated");
        }
        finally
        {
            IsChecking = false;
        }
    }

    internal async Task FixAsync(SecurityCheckItem item)
    {
        if (item.Check.Fix is not { } fix)
        {
            return;
        }

        if (fix.OpensPage is { } page)
        {
            Services.Navigate?.Invoke(page);
            return;
        }

        if (!CanEdit)
        {
            UiDialogs.RequestElevation();
            return;
        }

        var dialog = new SecurityFixWindow(item.Check) { Owner = System.Windows.Application.Current.MainWindow };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        IsChecking = true;
        try
        {
            var result = await Client.FixSecurityAsync(item.Check.Id, dialog.Value);
            Report = result.Report;
            LastMessage = result.Message;
        }
        catch (Exception ex)
        {
            UiDialogs.HandleError(ex, $"\"{fix.Label}\" did not work");
        }
        finally
        {
            IsChecking = false;
        }
    }
}
