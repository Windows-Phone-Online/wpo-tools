using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace WPO.Suite;

public sealed partial class MainWindow : Window
{
    private sealed record Selection(IStorageItem? Item, Func<InspectionReport> Inspect);

    public MainWindow()
    {
        InitializeComponent();
        DeviceButton.IsEnabled = OperatingSystem.IsWindows();
        PlatformNote.IsVisible = !DeviceButton.IsEnabled;
    }

    private async void OpenFirmware(Object? sender, RoutedEventArgs args) =>
        await RunAsync(() => ChooseFileAsync("Open a Lumia factory FFU", new FilePickerFileType("Factory FFU") { Patterns = ["*.ffu"] },
            InspectionReport.FromFirmware), "Checking the factory image signature and payload. Large files may take a few minutes.");

    private async void OpenGpt(Object? sender, RoutedEventArgs args) =>
        await RunAsync(() => ChooseFileAsync("Open a primary Nokia GPT snapshot", new FilePickerFileType("Primary GPT") { Patterns = ["*.bin", "*.gpt", "*.img"] },
            InspectionReport.FromPrimaryGpt), "Reading the primary GPT header and partition entries.");

    private async void OpenCapture(Object? sender, RoutedEventArgs args) =>
        await RunAsync(ChooseCaptureAsync, "Checking the disk image and its manifest. Large captures may take several minutes.");

    private async void OpenBoot(Object? sender, RoutedEventArgs args) =>
        await RunAsync(() => ChooseFileAsync("Open a saved Lumia boot observation", new FilePickerFileType("Boot observation") { Patterns = ["*.json"] },
            InspectionReport.FromBootObservation), "Reading the saved boot security fields.");

    private async void OpenBootImage(Object? sender, RoutedEventArgs args) =>
        await RunAsync(() => ChooseFileAsync("Open an RM-940 Linux boot image", new FilePickerFileType("Android boot image") { Patterns = ["*.img"] },
            InspectionReport.FromBootImage), "Verifying zImage, appended DTB, ramdisk and RM-940 safety invariants.");

    private async void OpenEfiesp(Object? sender, RoutedEventArgs args) =>
        await RunAsync(() => ChooseFileAsync("Open an EFIESP partition image", new FilePickerFileType("EFIESP image") { Patterns = ["*.img", "*.bin"] },
            InspectionReport.FromEfiesp), "Inspecting EFIESP BootShim, lk1st and BCD dual-boot settings.");

    private async void ReadDevice(Object? sender, RoutedEventArgs args)
    {
        if (!OperatingSystem.IsWindows()) return;
        await RunAsync(() => Task.FromResult<Selection?>(new Selection(null, InspectionReport.FromDevice)),
            "Reading device information over USB.");
    }

    private async Task<Selection?> ChooseFileAsync(String title, FilePickerFileType fileType, Func<String, InspectionReport> inspect)
    {
        IReadOnlyList<IStorageFile> selection = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            FileTypeFilter = [fileType, FilePickerFileTypes.All]
        });
        if (selection.Count == 0) return null;
        IStorageFile file = selection[0];
        return new Selection(file, () => inspect(GetLocalPath(file)));
    }

    private async Task<Selection?> ChooseCaptureAsync()
    {
        IReadOnlyList<IStorageFolder> selection = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Open the folder containing capture.json and disk.img",
            AllowMultiple = false
        });
        if (selection.Count == 0) return null;
        IStorageFolder directory = selection[0];
        return new Selection(directory, () => InspectionReport.FromCapture(GetLocalPath(directory)));
    }

    private static String GetLocalPath(IStorageItem item) =>
        item.TryGetLocalPath() ?? throw new IOException("Select an item stored on a local or mounted drive.");

    private async Task RunAsync(Func<Task<Selection?>> choose, String progress)
    {
        Actions.IsEnabled = false;
        String? selectedName = null;
        try
        {
            Selection? selection = await choose();
            if (selection is null) return;
            using IStorageItem? selectedItem = selection.Item;
            selectedName = selectedItem?.Name;
            BeginReport("Inspecting", selectedName, progress);
            BusyIndicator.IsVisible = true;

            InspectionReport report = await Task.Run(selection.Inspect);
            ReportTitle.Text = report.Title;
            ReportStatus.Text = report.Status;
            ReportFields.ItemsSource = report.Fields;
            PartitionRows.ItemsSource = report.Partitions;
            PartitionSection.IsVisible = report.Partitions.Length > 0;
        }
        catch (Exception error)
        {
            BeginReport("Inspection failed", selectedName, error.Message);
        }
        finally
        {
            BusyIndicator.IsVisible = false;
            Actions.IsEnabled = true;
        }
    }

    private void BeginReport(String title, String? fileName, String status)
    {
        ReportTitle.Text = title;
        FileNameLabel.Text = fileName;
        FileNameLabel.IsVisible = fileName is not null;
        ReportStatus.Text = status;
        ReportFields.ItemsSource = null;
        PartitionRows.ItemsSource = null;
        PartitionSection.IsVisible = false;
        Output.IsVisible = true;
    }
}
