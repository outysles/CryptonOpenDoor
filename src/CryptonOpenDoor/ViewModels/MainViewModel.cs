using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using Crypton.OpenDoor.App.Mvvm;
using Crypton.OpenDoor.Core;
using Microsoft.Win32;

namespace Crypton.OpenDoor.App.ViewModels;

public enum ScreenState { Empty, Scanning, Result, Error }

/// <summary>Hem soldaki süzgeç hem listedeki grup başlığı.</summary>
public sealed class PortGroup(PortKind kind, string description, Action changed) : ObservableObject
{
    private bool _isOn = true;
    private int _count;

    public PortKind Kind => kind;
    public string Title => Texts.Kind(kind);
    public string Description => description;
    public int Count { get => _count; set => Set(ref _count, value); }
    public bool IsOn { get => _isOn; set { if (Set(ref _isOn, value)) changed(); } }
}

public sealed class ByPortGroup(IReadOnlyList<PortGroup> groups) : GroupDescription
{
    public override object GroupNameFromItem(object item, int level, CultureInfo culture) => groups[(int)((PortRow)item).Kind];
}

public sealed class MainViewModel : ObservableObject
{
    private readonly ISystemSource _source;
    private readonly bool _elevated;
    private IReadOnlyList<PortRow> _rows = [];
    private PortRow? _selected;
    private bool _showEphemeral;
    private CancellationTokenSource? _scan;
    private DateTime _takenAt;

    public MainViewModel(ISystemSource source, bool elevated)
    {
        _source = source;
        _elevated = elevated;
        IsDemo = source is DemoSource;
        Groups =
        [
            new(PortKind.Allowed, "Önce bunlara bakın.", Refresh),
            new(PortKind.Uncertain, "Eldeki bilgi kesin konuşmaya yetmedi.", Refresh),
            new(PortKind.Blocked, "Kural değişirse açılabilir.", Refresh),
            new(PortKind.LocalOnly, "Ağdaki başka cihazlar doğrudan ulaşamaz.", Refresh),
        ];
        View = CreateView();
        ScanCommand = new AsyncCommand(ScanAsync);
        CancelCommand = new RelayCommand(CancelScan);
        SaveReportCommand = new RelayCommand(SaveReport, () => IsResult);
        RestartAdminCommand = new RelayCommand(RestartAsAdmin, () => !IsDemo && !_elevated);
    }

    public ICommand ScanCommand { get; }
    public ICommand CancelCommand { get; }
    public ICommand SaveReportCommand { get; }
    public ICommand RestartAdminCommand { get; }

    public ScreenState State { get; private set; } = ScreenState.Empty;
    public bool IsResult => State == ScreenState.Result;
    public string MessageTitle { get; private set; } = "Henüz tarama yapılmadı";
    public string MessageText { get; private set; } = "Ağdan bağlantı bekleyen programları ve güvenlik duvarının onlara izin verip vermediğini gösterir.\nBaşlamak için Tara’ya basın.";
    public string Status { get; private set; } = "Hazır.";
    public bool IsDemo { get; }

    public IReadOnlyList<Notice> Notices { get; private set; } = [];
    public bool HasNotices => Notices.Count > 0;
    public IReadOnlyList<PortGroup> Groups { get; }
    public ICollectionView View { get; private set; }
    public bool IsListEmpty => View.IsEmpty;
    public string ListEmptyText => _rows.Count == 0 ? "Bağlantı bekleyen program görmedik." : "Bu seçimle gösterilecek kapı yok.";

    public int EphemeralCount => _rows.Count(r => r.IsEphemeral);
    public bool ShowEphemeral { get => _showEphemeral; set { if (Set(ref _showEphemeral, value)) Refresh(); } }

    public PortRow? Selected
    {
        get => _selected;
        set { if (Set(ref _selected, value)) Raise(nameof(HasSelection)); }
    }
    public bool HasSelection => _selected != null;

    public void CancelScan() => _scan?.Cancel();

    private async Task ScanAsync()
    {
        var before = (State, MessageTitle, MessageText, Status);
        using var scan = _scan = new CancellationTokenSource();
        Show(ScreenState.Scanning, "Taranıyor", "Bekleyen kapılar okunuyor.", "Taranıyor…");
        var progress = new Progress<string>(step =>
        {
            if (State != ScreenState.Scanning) return;
            MessageText = step;
            Raise(nameof(MessageText));
        });
        try
        {
            // WaitAsync: yanıt vermeyen bir hizmet durdurmayı bekletmesin.
            ShowResult(await Task.Run(() => Scanner.Scan(_source, progress, scan.Token), scan.Token).WaitAsync(scan.Token));
        }
        catch (OperationCanceledException) { Show(before.State, before.MessageTitle, before.MessageText, before.Status); }
        catch (Exception)
        {
            Notices = []; // önceki taramanın uyarıları artık doğru olmayabilir
            Raise(nameof(HasNotices));
            Show(ScreenState.Error, "Tarama tamamlanamadı", "Açık kapıların listesi okunamadı. Yeniden denemek için Tara’ya basın.", "Tarama tamamlanamadı.");
        }
        finally { _scan = null; }
    }

    private void ShowResult(ScanResult result)
    {
        _rows = result.Rows;
        // Örnekte normal kullanıcının gördüğü uyarı da görünür; yeniden başlatma düğmesi olmaz.
        Notices = Texts.Notices(result.Firewall, IsDemo || _elevated); // örnek veride yönetici olmak bir şey değiştirmez
        View = CreateView();
        UpdateCounts();
        _takenAt = DateTime.Now;
        Show(ScreenState.Result, "", "", $"Son tarama: {_takenAt:HH:mm}");
        Raise(""); // sonuçla birlikte bütün özellikler değişir
        Selected = View.Cast<PortRow>().FirstOrDefault();
    }

    /// <summary>Liste Scanner'dan sıralı gelir; görünüme sıralama konmaz, bağlanınca silinebiliyor.</summary>
    private ICollectionView CreateView()
    {
        var view = new ListCollectionView(_rows.ToList()) { Filter = o => o is PortRow r && Groups[(int)r.Kind].IsOn && IsCounted(r) };
        view.GroupDescriptions.Add(new ByPortGroup(Groups));
        return view;
    }

    private bool IsCounted(PortRow row) => _showEphemeral || !row.IsEphemeral;

    private void UpdateCounts()
    {
        foreach (var group in Groups) group.Count = _rows.Count(r => r.Kind == group.Kind && IsCounted(r));
    }

    private void Refresh()
    {
        UpdateCounts();
        View.Refresh();
        Raise(nameof(IsListEmpty));
    }

    private void Show(ScreenState state, string title, string text, string status)
    {
        (State, MessageTitle, MessageText) = (state, title, text);
        Raise(nameof(State));
        Raise(nameof(IsResult));
        Raise(nameof(MessageTitle));
        Raise(nameof(MessageText));
        SetStatus(status);
    }

    private void SetStatus(string status)
    {
        Status = status;
        Raise(nameof(Status));
    }

    private void SaveReport()
    {
        var dialog = new SaveFileDialog
        {
            Title = "Raporu kaydet",
            Filter = "Web sayfası (*.html)|*.html|Tablo (*.csv)|*.csv",
            FileName = $"{(IsDemo ? "ornek-" : "")}kapi-raporu-{_takenAt:yyyy-MM-dd}",
        };
        if (dialog.ShowDialog() != true) return;
        try
        {
            ReportWriter.Write(new Report(_rows, Notices, _takenAt, IsDemo), dialog.FileName);
            SetStatus("Rapor kaydedildi: " + dialog.FileName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SetStatus("Rapor kaydedilemedi. Başka bir klasör seçip yeniden deneyin.");
        }
    }

    private void RestartAsAdmin()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (Win32Exception) { SetStatus("Yönetici izni verilmedi."); }
    }
}
