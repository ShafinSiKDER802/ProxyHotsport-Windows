using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Threading;
namespace HotspotProxy;

public partial class MainWindow : Window
{
    TransparentRedirector? _redir;
    ProxyRelay? _relay;
    bool _running, _warned;
    DateTime _startedAt;
    readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };

    public MainWindow()
    {
        InitializeComponent();
        var s = AppSettings.Load();
        Ssid.Text = s.Ssid; Pass.Text = s.Passphrase; Type.SelectedIndex = (int)s.Upstream;
        Host.Text = s.UpstreamHost; PortBox.Text = s.UpstreamPort.ToString();
        User.Text = s.UpstreamUser; UPass.Text = s.UpstreamPass;
        Fallback.IsChecked = s.FallbackToDirect; Quic.IsChecked = s.BlockQuic;
        Gateway.Text = s.GatewayIp; RelayPort.Text = s.RelayPort.ToString();

        _timer.Tick += (_, _) =>
        {
            if (!_running || _redir == null || _relay == null) return;
            Status.Text = $"Running | {_redir.Stats} | {_relay.Stats}";
            if (!_warned && DateTime.UtcNow - _startedAt > TimeSpan.FromSeconds(40) && _redir.Syns == 0)
            {
                _warned = true;
                Log("WARNING: no TCP traffic from hotspot devices has been captured. Connect a phone to the hotspot and open a website. " +
                    "If this persists, check the gateway IP above and that WinDivert is loaded.");
            }
        };
        Closing += async (_, _) => { if (_running) await StopAll(); };
    }

    void Log(string m) => Dispatcher.BeginInvoke(() =>
    {
        LogBox.AppendText($"{DateTime.Now:HH:mm:ss}  {m}\n");
        if (LogBox.LineCount > 2000) LogBox.Clear();
        LogBox.ScrollToEnd();
    });

    AppSettings Gather() => new()
    {
        Ssid = Ssid.Text.Trim(), Passphrase = Pass.Text,
        Upstream = (UpstreamType)Type.SelectedIndex,
        UpstreamHost = Host.Text.Trim(), UpstreamPort = int.Parse(PortBox.Text),
        UpstreamUser = User.Text, UpstreamPass = UPass.Text,
        FallbackToDirect = Fallback.IsChecked == true, BlockQuic = Quic.IsChecked == true,
        GatewayIp = Gateway.Text.Trim(), RelayPort = int.Parse(RelayPort.Text)
    };

    static void Netsh(string args)
    {
        try { Process.Start(new ProcessStartInfo("netsh", args) { CreateNoWindow = true, UseShellExecute = false })?.WaitForExit(5000); } catch { }
    }

    static (string Ip, int IfIdx)? FindHotspotIp(string preferred)
    {
        (string Ip, int IfIdx)? fallback = null;
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            var props = nic.GetIPProperties();
            bool hasGateway = props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any));
            bool hotspotNic = nic.Description.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase)
                           || nic.Description.Contains("Hosted Network", StringComparison.OrdinalIgnoreCase);
            int idx = 0;
            try { idx = props.GetIPv4Properties().Index; } catch { }
            foreach (var ua in props.UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                string ip = ua.Address.ToString();
                if (ip.StartsWith("169.254.")) continue; // link-local placeholder, not the real hotspot IP
                if (ip == preferred) return (ip, idx);
                if (hotspotNic && !hasGateway && fallback == null) fallback = (ip, idx);
            }
        }
        return fallback;
    }

    void DumpAdapters()
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            var ips = string.Join(", ", nic.GetIPProperties().UnicastAddresses
                .Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork).Select(u => u.Address.ToString()));
            Log($"  adapter: {nic.Name} | {nic.Description} | {ips}");
        }
    }

    async void Test_Click(object sender, RoutedEventArgs e)
    {
        TestBtn.IsEnabled = false;
        try
        {
            var s = Gather();
            Log($"Testing upstream ({s.Upstream})...");
            Log(await new ProxyRelay(s, Log).TestAsync());
        }
        catch (Exception ex) { Log("ERROR: " + ex.Message); }
        TestBtn.IsEnabled = true;
    }

    async void Start_Click(object sender, RoutedEventArgs e)
    {
        StartBtn.IsEnabled = false;
        try
        {
            var s = Gather(); s.Save();
            foreach (var f in new[] { "WinDivert.dll", "WinDivert64.sys" })
                if (!File.Exists(Path.Combine(AppContext.BaseDirectory, f)))
                    throw new FileNotFoundException($"{f} is missing next to HotspotProxy.exe ({AppContext.BaseDirectory})");

            Netsh("advfirewall firewall delete rule name=\"HotspotProxy relay\"");
            Netsh($"advfirewall firewall add rule name=\"HotspotProxy relay\" dir=in action=allow protocol=TCP localport={s.RelayPort}");

            _relay = new ProxyRelay(s, Log);

            Log("Starting Windows hotspot...");
            var err = await HotspotManager.StartAsync(s.Ssid, s.Passphrase);
            if (err != "") throw new Exception(err);
            Log($"Hotspot '{s.Ssid}' is on.");

            string pref = s.GatewayIp.StartsWith("169.254.") ? "192.168.137.1" : s.GatewayIp;
            (string Ip, int IfIdx)? found = null;
            Log("Waiting for the hotspot adapter to get its IP...");
            for (int i = 0; i < 30 && found == null; i++)
            {
                found = FindHotspotIp(pref);
                if (found == null) await Task.Delay(500);
            }
            string gw; int ifIdx = 0;
            if (found == null)
            {
                Log($"WARNING: hotspot adapter IP not found, using {pref}. Active adapters:");
                DumpAdapters();
                gw = pref;
            }
            else
            {
                gw = found.Value.Ip; ifIdx = found.Value.IfIdx;
                Log($"Hotspot gateway IP: {gw} (interface index {ifIdx})");
            }
            if (gw != s.GatewayIp) { s.GatewayIp = gw; Gateway.Text = gw; s.Save(); }

            _redir = new TransparentRedirector(gw, ifIdx, s.RelayPort, s.BlockQuic, Log);
            _relay.Resolver = _redir.TryGetOriginal;
            _relay.Start();
            _redir.Start();

            _running = true; _warned = false; _startedAt = DateTime.UtcNow;
            Status.Text = "Running"; StopBtn.IsEnabled = true; _timer.Start();

            _ = Task.Run(async () => Log("Upstream check: " + await new ProxyRelay(s, Log).TestAsync()));
        }
        catch (Exception ex)
        {
            Log("ERROR: " + ex.Message);
            await StopAll();
            StartBtn.IsEnabled = true;
        }
    }

    async void Stop_Click(object sender, RoutedEventArgs e) => await StopAll();

    async Task StopAll()
    {
        _timer.Stop();
        _redir?.Dispose(); _redir = null;
        _relay?.Stop(); _relay = null;
        try { await HotspotManager.StopAsync(); } catch { }
        _running = false; Status.Text = "Stopped";
        StartBtn.IsEnabled = true; StopBtn.IsEnabled = false;
        Log("Stopped.");
    }
}
