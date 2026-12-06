# Hotspot Proxy Gateway (Windows 11)

Turns the PC into a Wi-Fi hotspot (internet from Ethernet) and forces **all TCP traffic from hotspot devices**
through a proxy running on this PC (Clash, v2ray, a SOCKS5/HTTP proxy, ...).

## How it works
1. `HotspotManager` starts the built-in Windows Mobile Hotspot (shares the Ethernet connection).
2. `TransparentRedirector` (WinDivert, network layer) catches TCP from the hotspot subnet and
   redirects it to the local relay, remembering each connection's original destination.
3. `ProxyRelay` opens a SOCKS5 / HTTP CONNECT tunnel to your proxy for that destination and pipes the data.
   If the proxy fails and fallback is on, it connects directly over Ethernet.

## Build
1. Install the .NET 8 SDK (+ "Windows 10/11 SDK" workload comes with it for WPF).
2. Download WinDivert 2.2.x (x64) from https://reqrypt.org/windivert.html and copy
   `WinDivert.dll` and `WinDivert64.sys` into this folder.
3. `dotnet publish -c Release -r win-x64 --self-contained false`
4. Run `bin\Release\net8.0-windows10.0.19041.0\win-x64\publish\HotspotProxy.exe` (it asks for Administrator).

## Using it with Proxifier
Proxifier is a client, not a proxy server, so pick one of:
- **Direct mode**: in this app choose *Direct*, then in Proxifier add a rule: Application = `HotspotProxy.exe` -> your proxy.
  Every hotspot connection then leaves via HotspotProxy.exe and Proxifier proxies it.
- **SOCKS5/HTTP mode**: point the app at any local proxy port (Clash/v2ray/etc.).

## Limitations (v1)
- TCP only. UDP (QUIC, some DNS, games) still goes direct through Windows' hotspot NAT.
- Client DNS is answered by Windows ICS directly; destinations are sent to the proxy as IPs, so domain-based
  rules need SNI sniffing enabled in your proxy.
- IPv4 only. Hotspot subnet is assumed to be the Windows default 192.168.137.0/24.
- Not compiled/tested in my environment: expect a small round of fixes on first run.
