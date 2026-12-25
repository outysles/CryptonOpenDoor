using System.Windows;
using System.Windows.Controls;

namespace Crypton.OpenDoor.App;

public partial class MainWindow : Window
{
    public MainWindow() => InitializeComponent();

    // Yeni kapı seçilince ayrıntı baştan okunur.
    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e) => DetailScroll.ScrollToTop();
}
