using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
namespace HotspotProxy;

public delegate bool OriginalDestResolver(IPEndPoint client, out IPAddress ip, out int port);

/// <summary>Accepts redirected hotspot connections and relays them via the upstream proxy (or directly).</summary>
public sealed class ProxyRelay
{
    readonly AppSettings _s;
    readonly Action<string> _log;
    TcpListener? _listener;
    CancellationTokenSource? _cts;
    long _viaProxy, _viaDirect, _fallback, _failed;
    public OriginalDestResolver? Resolver { get; set; }

    public string Stats =>
        $"via proxy {Interlocked.Read(ref _viaProxy)}, direct {Interlocked.Read(ref _viaDirect)}, FALLBACK {Interlocked.Read(ref _fallback)}, failed {Interlocked.Read(ref _failed)}";

    public ProxyRelay(AppSettings s, Action<string> log) { _s = s; _log = log; }

    public void Start()
    {
        _cts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Any, _s.RelayPort);
        _listener.Start(512);
        _ = AcceptLoop(_cts.Token);
        _log($"Relay listening on port {_s.RelayPort}.");
    }

    public void Stop() { _cts?.Cancel(); _listener?.Stop(); }

    async Task AcceptLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { var c = await _listener!.AcceptTcpClientAsync(ct); _ = Handle(c); }
            catch { if (ct.IsCancellationRequested) break; }
        }
    }

    async Task Handle(TcpClient client)
    {
        using var owner = client;
        client.NoDelay = true;
        var ep = (IPEndPoint)client.Client.RemoteEndPoint!;
        if (Resolver == null || !Resolver(ep, out var ip, out int port))
        {
            Interlocked.Increment(ref _failed);
            _log($"Relay got a connection from {ep} but has no original destination (dropped).");
            return;
        }

        TcpClient up;
        string via;
        try
        {
            up = await ConnectUpstream(ip, port);
            if (_s.Upstream == UpstreamType.Direct) { via = "Direct"; Interlocked.Increment(ref _viaDirect); }
            else { via = _s.Upstream.ToString(); Interlocked.Increment(ref _viaProxy); }
        }
        catch (Exception ex)
        {
            if (!_s.FallbackToDirect || _s.Upstream == UpstreamType.Direct)
            {
                Interlocked.Increment(ref _failed);
                _log($"FAILED {ep.Address} -> {ip}:{port}: {ex.Message}");
                return;
            }
            _log($"PROXY FAILED ({ex.Message}) -> falling back to direct for {ip}:{port}");
            try { up = await ConnectTcp(ip.ToString(), port, 8000); via = "Direct (fallback)"; Interlocked.Increment(ref _fallback); }
            catch (Exception ex2)
            {
                Interlocked.Increment(ref _failed);
                _log($"FAILED {ep.Address} -> {ip}:{port}: {ex2.Message}");
                return;
            }
        }

        using var upOwner = up;
        _log($"{ep.Address} -> {ip}:{port} via {via}");
        var a = client.GetStream(); var b = up.GetStream();
        var t1 = a.CopyToAsync(b); var t2 = b.CopyToAsync(a);
        try { await Task.WhenAny(t1, t2); } catch { }
    }

    /// <summary>Connects through the configured upstream to 1.1.1.1:443 and reports the result.</summary>
    public async Task<string> TestAsync()
    {
        try
        {
            using var c = await ConnectUpstream(IPAddress.Parse("1.1.1.1"), 443);
            if (_s.Upstream == UpstreamType.Direct)
            {
                await Task.Delay(8000);
                return "Direct connection to 1.1.1.1:443 OK (held open 8 s: HotspotProxy.exe should be visible in Proxifier's connection list now).";
            }
            return $"{_s.Upstream} proxy {_s.UpstreamHost}:{_s.UpstreamPort} works (reached 1.1.1.1:443 through it).";
        }
        catch (Exception ex) { return "FAILED: " + ex.Message; }
    }

    static async Task<TcpClient> ConnectTcp(string host, int port, int timeoutMs)
    {
        var c = new TcpClient { NoDelay = true };
        using var cts = new CancellationTokenSource(timeoutMs);
        try { await c.ConnectAsync(host, port, cts.Token); }
        catch { c.Dispose(); throw; }
        return c;
    }

    async Task<TcpClient> ConnectUpstream(IPAddress ip, int port)
    {
        switch (_s.Upstream)
        {
            case UpstreamType.Direct: // Proxifier (rule for HotspotProxy.exe) proxies this connection
                return await ConnectTcp(ip.ToString(), port, 8000);
            case UpstreamType.Socks5: return await Socks5(ip, port);
            default: return await HttpConnect(ip, port);
        }
    }

    async Task<TcpClient> Socks5(IPAddress ip, int port)
    {
        var c = await ConnectTcp(_s.UpstreamHost, _s.UpstreamPort, 3000);
        try
        {
            using var cts = new CancellationTokenSource(5000);
            var ct = cts.Token; var st = c.GetStream();
            bool auth = _s.UpstreamUser.Length > 0;
            await st.WriteAsync(auth ? new byte[] { 5, 2, 0, 2 } : new byte[] { 5, 1, 0 }, ct);
            var r = new byte[2]; await st.ReadExactlyAsync(r, ct);
            if (r[0] != 5) throw new IOException("Not a SOCKS5 server");
            if (r[1] == 2)
            {
                var u = Encoding.UTF8.GetBytes(_s.UpstreamUser); var p = Encoding.UTF8.GetBytes(_s.UpstreamPass);
                var m = new byte[3 + u.Length + p.Length];
                m[0] = 1; m[1] = (byte)u.Length; u.CopyTo(m, 2); m[2 + u.Length] = (byte)p.Length; p.CopyTo(m, 3 + u.Length);
                await st.WriteAsync(m, ct); await st.ReadExactlyAsync(r, ct);
                if (r[1] != 0) throw new IOException("SOCKS5 auth failed");
            }
            else if (r[1] != 0) throw new IOException("SOCKS5 auth method rejected");

            var req = new byte[10] { 5, 1, 0, 1, 0, 0, 0, 0, (byte)(port >> 8), (byte)port };
            ip.GetAddressBytes().CopyTo(req, 4);
            await st.WriteAsync(req, ct);
            var h = new byte[4]; await st.ReadExactlyAsync(h, ct);
            if (h[1] != 0) throw new IOException($"SOCKS5 connect refused (code {h[1]})");
            int rest = h[3] == 1 ? 6 : h[3] == 4 ? 18 : 0;
            if (h[3] == 3) { var l = new byte[1]; await st.ReadExactlyAsync(l, ct); rest = l[0] + 2; }
            await st.ReadExactlyAsync(new byte[rest], ct);
            return c;
        }
        catch { c.Dispose(); throw; }
    }

    async Task<TcpClient> HttpConnect(IPAddress ip, int port)
    {
        var c = await ConnectTcp(_s.UpstreamHost, _s.UpstreamPort, 3000);
        try
        {
            using var cts = new CancellationTokenSource(5000);
            var ct = cts.Token; var st = c.GetStream();
            var sb = new StringBuilder($"CONNECT {ip}:{port} HTTP/1.1\r\nHost: {ip}:{port}\r\n");
            if (_s.UpstreamUser.Length > 0)
                sb.Append("Proxy-Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_s.UpstreamUser}:{_s.UpstreamPass}")) + "\r\n");
            sb.Append("\r\n");
            await st.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct);

            var resp = new StringBuilder(); var one = new byte[1];
            while (!resp.ToString().EndsWith("\r\n\r\n") && resp.Length < 8192)
            { await st.ReadExactlyAsync(one, ct); resp.Append((char)one[0]); }
            var line = resp.ToString().Split("\r\n")[0];
            if (!line.Contains(" 200")) throw new IOException("HTTP proxy replied: " + line);
            return c;
        }
        catch { c.Dispose(); throw; }
    }
}
