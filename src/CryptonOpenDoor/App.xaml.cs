using System.Windows;
using Crypton.OpenDoor.App.ViewModels;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            MessageBox.Show("Beklenmeyen bir hata oldu. Uygulamayı kapatıp yeniden açın.\n\nHata türü: " + args.Exception.GetType().Name, "Crypton OpenDoor", MessageBoxButton.OK, MessageBoxImage.Error);
        };
        ISystemSource source = e.Args.Contains("--demo") ? new DemoSource() : new WindowsSource();
        var viewModel = new MainViewModel(source, Environment.IsPrivilegedProcess);
        MainWindow = new MainWindow { DataContext = viewModel };
        MainWindow.Closed += (_, _) => viewModel.CancelScan();
        MainWindow.Show();
        if (viewModel.IsDemo) viewModel.ScanCommand.Execute(null);
    }
}
