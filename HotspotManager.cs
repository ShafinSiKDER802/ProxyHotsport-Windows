using Windows.Networking.Connectivity;
using Windows.Networking.NetworkOperators;
namespace HotspotProxy;

/// <summary>Controls the built-in Windows Mobile Hotspot, sharing the current internet connection (Ethernet).</summary>
public static class HotspotManager
{
    static NetworkOperatorTetheringManager? Manager()
    {
        var profile = NetworkInformation.GetInternetConnectionProfile();
        return profile == null ? null : NetworkOperatorTetheringManager.CreateFromConnectionProfile(profile);
    }

    /// <returns>empty string on success, otherwise an error message</returns>
    public static async Task<string> StartAsync(string ssid, string passphrase)
    {
        var m = Manager();
        if (m == null) return "No internet connection profile found (is Ethernet connected?).";
        if (m.TetheringOperationalState == TetheringOperationalState.On) return "";
        var cfg = new NetworkOperatorTetheringAccessPointConfiguration { Ssid = ssid, Passphrase = passphrase };
        await m.ConfigureAccessPointAsync(cfg);
        var r = await m.StartTetheringAsync();
        return r.Status == TetheringOperationStatus.Success ? "" : (r.AdditionalErrorMessage ?? r.Status.ToString());
    }

    public static async Task StopAsync()
    {
        var m = Manager();
        if (m != null && m.TetheringOperationalState == TetheringOperationalState.On)
            await m.StopTetheringAsync();
    }
}
