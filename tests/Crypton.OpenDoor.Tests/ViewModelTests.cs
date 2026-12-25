using System.ComponentModel;
using System.Runtime.ExceptionServices;
using System.Windows.Threading;
using Crypton.OpenDoor.App.ViewModels;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Ekranın arkasındaki akış; pencere açılmaz.</summary>
public class ViewModelTests
{
    private sealed class FakeSource(Func<SystemSnapshot> read) : ISystemSource
    {
        public SystemSnapshot Read(IProgress<string>? progress, CancellationToken ct) => read();
    }

    /// <summary>WPF gibi: tek iş parçacığı ve ileti döngüsü.</summary>
    private static void OnUiThread(Action test)
    {
        ExceptionDispatchInfo? error = null;
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
            try { test(); }
            catch (Exception ex) { error = ExceptionDispatchInfo.Capture(ex); }
            finally { Dispatcher.CurrentDispatcher.InvokeShutdown(); }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        error?.Throw();
    }

    private static void Scan(MainViewModel viewModel, bool stop = false)
    {
        var frame = new DispatcherFrame();
        void Changed(object? sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName != nameof(MainViewModel.State)) return;
            // Düşük öncelik: komutun kalan işleri de bitsin.
            if (viewModel.State != ScreenState.Scanning) Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.Background, () => frame.Continue = false);
            else if (stop) viewModel.CancelCommand.Execute(null);
        }
        viewModel.PropertyChanged += Changed;
        var limit = new DispatcherTimer(TimeSpan.FromMinutes(1), DispatcherPriority.Normal, (_, _) => frame.Continue = false, Dispatcher.CurrentDispatcher);
        viewModel.ScanCommand.Execute(null);
        Dispatcher.PushFrame(frame);
        limit.Stop();
        viewModel.PropertyChanged -= Changed;
        Assert.NotEqual(ScreenState.Scanning, viewModel.State);
        Assert.True(viewModel.ScanCommand.CanExecute(null));
    }

    private static List<PortRow> Shown(MainViewModel viewModel) => viewModel.View.Cast<PortRow>().ToList();

    [Fact]
    public void Ornek_veri_ekrani_dolar_ve_ilk_satir_secilir() => OnUiThread(() =>
    {
        var viewModel = new MainViewModel(new DemoSource(), elevated: false);
        Assert.False(viewModel.SaveReportCommand.CanExecute(null));
        Scan(viewModel);

        Assert.True(viewModel.IsResult && viewModel.IsDemo && viewModel.HasSelection && !viewModel.IsListEmpty);
        Assert.Equal("1433", viewModel.Selected!.PortText);
        Assert.Equal([3, 2, 2, 2], viewModel.Groups.Select(g => g.Count));
        Assert.Equal(viewModel.Groups, viewModel.View.Groups.Cast<System.Windows.Data.CollectionViewGroup>().Select(g => g.Name));
        Assert.False(viewModel.HasNotices);
        Assert.False(viewModel.RestartAdminCommand.CanExecute(null));
        Assert.True(viewModel.SaveReportCommand.CanExecute(null));
    });

    [Fact]
    public void Suzgecler_listeyi_ve_sayilari_gunceller() => OnUiThread(() =>
    {
        var viewModel = new MainViewModel(new DemoSource(), true);
        Scan(viewModel);
        Assert.Equal((9, 1), (Shown(viewModel).Count, viewModel.EphemeralCount));
        viewModel.ShowEphemeral = true;
        Assert.Equal((10, 3), (Shown(viewModel).Count, viewModel.Groups[(int)PortKind.Blocked].Count));

        viewModel.Groups[(int)PortKind.Allowed].IsOn = false;
        Assert.Equal((7, 3), (Shown(viewModel).Count, viewModel.Groups[(int)PortKind.Allowed].Count));
        Scan(viewModel); // seçimler yeni taramada da korunur
        Assert.Equal((7, PortKind.Uncertain), (Shown(viewModel).Count, viewModel.Selected!.Kind));

        foreach (var group in viewModel.Groups) group.IsOn = false;
        Assert.True(viewModel.IsListEmpty);
        Assert.Equal("Bu seçimle gösterilecek kapı yok.", viewModel.ListEmptyText);
    });

    [Fact]
    public void Durdur_onceki_ekrana_doner() => OnUiThread(() =>
    {
        var viewModel = new MainViewModel(new DemoSource(), false);
        Scan(viewModel, stop: true);
        Assert.Equal((ScreenState.Empty, "Hazır."), (viewModel.State, viewModel.Status));
        Scan(viewModel);
        Scan(viewModel, stop: true);
        Assert.True(viewModel.IsResult);
        Assert.StartsWith("Son tarama:", viewModel.Status);
    });

    [Fact]
    public void Hata_ve_bos_sonuc_ayri_gorunur() => OnUiThread(() =>
    {
        var broken = new MainViewModel(new FakeSource(() => throw new Win32Exception(5)), true);
        Scan(broken);
        Assert.Equal((ScreenState.Error, "Tarama tamamlanamadı."), (broken.State, broken.Status));
        Assert.False(broken.SaveReportCommand.CanExecute(null));

        // Eski taramanın uyarıları hata ekranında kalmaz.
        var first = true;
        var later = new MainViewModel(new FakeSource(() => first ? new([], new Dictionary<int, ProcessDetail>(), new([], []) { Readable = false }) : throw new Win32Exception(5)), true);
        Scan(later);
        Assert.True(later.HasNotices);
        first = false;
        Scan(later);
        Assert.Equal((ScreenState.Error, false), (later.State, later.HasNotices));

        var empty = new MainViewModel(new FakeSource(() => new([], new Dictionary<int, ProcessDetail>(), new([], []) { Readable = false })), false);
        Scan(empty);
        Assert.True(empty.IsResult && empty.IsListEmpty && !empty.HasSelection);
        Assert.Equal("Bağlantı bekleyen program görmedik.", empty.ListEmptyText);
        Assert.Equal([true, false], empty.Notices.Select(n => n.IsCritical));
        Assert.True(empty.RestartAdminCommand.CanExecute(null));
    });
}
