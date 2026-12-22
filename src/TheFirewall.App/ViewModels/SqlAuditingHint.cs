using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using TheFirewall.App.Services;
using TheFirewall.Core.Monitoring;

namespace TheFirewall.App.ViewModels;

/// <summary>
/// Explains why SQL Server logins are missing and offers to fix it: SQL Server only writes failed logins to the Windows
/// log unless its "Login auditing" setting includes successful ones.
/// </summary>
public sealed partial class SqlAuditingHint(AppServices services) : ObservableObject
{
    private SqlServerInstance? instance;

    [ObservableProperty]
    public partial bool IsVisible { get; set; }

    [ObservableProperty]
    public partial string Text { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string ButtonText { get; set; } = string.Empty;

    /// <summary>Missing failed logins leave the server unprotected, so that hint is shown as a warning and can't be hidden.</summary>
    [ObservableProperty]
    public partial bool IsWarning { get; set; }

    public async Task RefreshAsync()
    {
        try
        {
            Show(await services.Client.GetSqlServersAsync());
        }
        catch (Exception)
        {
            // An older service, or it is just restarting: nothing to show.
            IsVisible = false;
        }
    }

    private void Show(IReadOnlyList<SqlServerInstance> instances)
    {
        instance = instances.Where(i => i.State != SqlAuditingState.Fine).OrderBy(i => i.State).ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
        if (instance is null)
        {
            IsVisible = false;
            return;
        }

        IsWarning = instance.State == SqlAuditingState.NoFailures;
        (Text, ButtonText) = instance.State switch
        {
            SqlAuditingState.NoFailures => ($"SQL Server ({instance.Name}) doesn't write failed logins to the Windows log, so attacks on it can't be seen or stopped.", "Log every login…"),
            SqlAuditingState.NoSuccesses => ($"SQL Server ({instance.Name}) only writes failed logins to the Windows log, so successful SQL Server sign-ins can't be shown here.", "Log every login…"),
            _ => ($"SQL Server ({instance.Name}) shows every login here after it restarts.", "Restart SQL Server…"),
        };
        IsVisible = IsWarning || services.Preferences.HiddenSqlHint != Key(instance);
    }

    private static string Key(SqlServerInstance instance) => $"{instance.Name}:{instance.State}";

    [RelayCommand]
    private void Hide()
    {
        if (instance is not null)
        {
            services.Preferences.HiddenSqlHint = Key(instance);
            services.Preferences.Save();
        }

        IsVisible = false;
    }

    [RelayCommand]
    private async Task FixAsync()
    {
        if (instance is null)
        {
            return;
        }

        if (!services.Client.CanMakeChanges)
        {
            UiDialogs.RequestElevation();
            return;
        }

        var name = instance.Name;
        try
        {
            if (instance.State != SqlAuditingState.RestartNeeded)
            {
                if (!UiDialogs.Confirm("Log every SQL Server login",
                        $"TheFirewall sets \"Login auditing\" of SQL Server ({name}) to \"Both failed and successful logins\". " +
                        "It is the same setting as in SQL Server Management Studio under Server Properties > Security.\n\n" +
                        "SQL Server reads it when it starts, so it applies after its next restart. Nothing is restarted now. Continue?"))
                {
                    return;
                }

                Show(await services.Client.ChangeSqlAuditingAsync(name, restart: false));
            }

            if (instance is { State: SqlAuditingState.RestartNeeded } &&
                UiDialogs.Confirm($"Restart SQL Server ({name}) now?",
                    "Websites and programs that use its databases are disconnected and can't use them for up to a minute.\n\n" +
                    "Choose No to do it at a quieter time: use the button on this page, or restart Windows.", destructive: true, defaultNo: true))
            {
                Show(await services.Client.ChangeSqlAuditingAsync(name, restart: true));
            }
        }
        catch (Exception ex)
        {
            UiDialogs.HandleError(ex, "SQL Server logins");
            await RefreshAsync();
        }
    }
}
