using System.IO;
using System.Text.Json;
namespace HotspotProxy;

public enum UpstreamType { Socks5, HttpConnect, Direct }

public class AppSettings
{
    public string Ssid { get; set; } = "Win11-Hotspot";
    public string Passphrase { get; set; } = "ChangeMe1234";
    public UpstreamType Upstream { get; set; } = UpstreamType.Socks5;
    public string UpstreamHost { get; set; } = "127.0.0.1";
    public int UpstreamPort { get; set; } = 1080;
    public string UpstreamUser { get; set; } = "";
    public string UpstreamPass { get; set; } = "";
    public bool FallbackToDirect { get; set; } = true;
    public bool BlockQuic { get; set; } = true;
    public int RelayPort { get; set; } = 8899;
    public string GatewayIp { get; set; } = "192.168.137.1"; // Windows hotspot (ICS) default

    static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "HotspotProxy", "settings.json");

    public static AppSettings Load()
    {
        try { if (File.Exists(FilePath)) return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new(); }
        catch { }
        return new();
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
    }
}
