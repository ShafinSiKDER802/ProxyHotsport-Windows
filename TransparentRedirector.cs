using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
namespace HotspotProxy;

/// <summary>
/// Hotspot clients' internet traffic is *forwarded* through the PC, so it appears on WinDivert's
/// NETWORK_FORWARD layer. We capture client TCP there, rewrite the destination to the local relay
/// (gatewayIp:relayPort) and inject it as an inbound packet so the local TCP stack delivers it to the relay.
/// Replies from the relay (a local outbound packet on the NETWORK layer) get their source rewritten back
/// to the original server. Client UDP/443 (QUIC) can be dropped so browsers fall back to TCP.
/// </summary>
public sealed class TransparentRedirector : IDisposable
{
    sealed class Map { public uint DstIp; public ushort DstPort; public long Last; }
    enum R { Pass, Drop, Rewritten }

    readonly ConcurrentDictionary<ulong, Map> _map = new();
    readonly uint _gw;
    readonly int _ifIdx;
    readonly ushort _port;
    readonly string _gwStr, _prefix;
    readonly bool _blockQuic;
    readonly Action<string> _log;
    IntPtr _net = WinDivertNative.Invalid, _fwd = WinDivertNative.Invalid;
    Thread? _netThread, _fwdThread;
    System.Threading.Timer? _prune;
    volatile bool _run;
    long _syns, _clientPkts, _replyPkts, _quicDropped, _fwdSeen, _netSeen;

    public long Syns => Interlocked.Read(ref _syns);
    public string Stats =>
        $"seen: forward-layer {Interlocked.Read(ref _fwdSeen)}, network-layer {Interlocked.Read(ref _netSeen)} | " +
        $"SYN {Syns}, client pkts {Interlocked.Read(ref _clientPkts)}, replies {Interlocked.Read(ref _replyPkts)}, QUIC dropped {Interlocked.Read(ref _quicDropped)}";

    public TransparentRedirector(string gatewayIp, int hotspotIfIdx, int relayPort, bool blockQuic, Action<string> log)
    {
        _gwStr = gatewayIp;
        _gw = BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(gatewayIp).GetAddressBytes());
        _ifIdx = hotspotIfIdx;
        _prefix = string.Join('.', gatewayIp.Split('.').Take(3));
        _port = (ushort)relayPort;
        _blockQuic = blockQuic;
        _log = log;
    }

    static ulong Key(uint ip, ushort port) => ((ulong)ip << 16) | port;
    static string Ip(uint v) => $"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}";

    public bool TryGetOriginal(IPEndPoint client, out IPAddress ip, out int port)
    {
        uint c = BinaryPrimitives.ReadUInt32BigEndian(client.Address.GetAddressBytes());
        if (_map.TryGetValue(Key(c, (ushort)client.Port), out var m))
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(b, m.DstIp);
            ip = new IPAddress(b); port = m.DstPort; return true;
        }
        ip = IPAddress.None; port = 0; return false;
    }

    IntPtr Open(string filter, int layer, string name)
    {
        _log($"WinDivert {name} filter: {filter}");
        var h = WinDivertNative.WinDivertOpen(filter, layer, 0, 0);
        if (h == WinDivertNative.Invalid)
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                $"WinDivertOpen ({name}) failed (run as Administrator; WinDivert.dll and WinDivert64.sys must be next to the exe)");
        return h;
    }

    public void Start()
    {
        string clients = $"ip.SrcAddr >= {_prefix}.2 and ip.SrcAddr <= {_prefix}.254";
        string toOutside = $"ip.DstAddr < 224.0.0.0 and (ip.DstAddr < {_prefix}.0 or ip.DstAddr > {_prefix}.255)";

        // Forwarded client traffic (this is where hotspot traffic really is)
        string fwdProto = _blockQuic ? "(tcp or (udp and udp.DstPort == 443))" : "tcp";
        string fwdFilter = $"ip and {fwdProto} and {clients} and {toOutside}";

        // Network layer: replies from our relay (local outbound), plus a safety net for inbound client packets
        string quic = _blockQuic ? $" or (udp and inbound and udp.DstPort == 443 and {clients})" : "";
        string netFilter =
            "ip and (" +
            "(tcp and (" +
            $"(inbound and {clients} and {toOutside}) or " +
            $"(outbound and ip.SrcAddr == {_gwStr} and tcp.SrcPort == {_port}))) " + quic + ")";

        _net = Open(netFilter, 0 /*NETWORK*/, "network");
        _fwd = Open(fwdFilter, 1 /*NETWORK_FORWARD*/, "forward");

        _run = true;
        _netThread = new Thread(NetLoop) { IsBackground = true, Name = "WinDivert-net" };
        _fwdThread = new Thread(FwdLoop) { IsBackground = true, Name = "WinDivert-fwd" };
        _netThread.Start(); _fwdThread.Start();

        _prune = new System.Threading.Timer(_ =>
        {
            long limit = Environment.TickCount64 - 30 * 60 * 1000;
            foreach (var kv in _map) if (kv.Value.Last < limit) _map.TryRemove(kv.Key, out Map? removed);
        }, null, 60_000, 60_000);
        _log($"Redirector running (hotspot interface index {_ifIdx}).");
    }

    void NetLoop()
    {
        var buf = new byte[65535];
        var addr = new WinDivertAddress();
        int errs = 0;
        while (_run)
        {
            if (!WinDivertNative.WinDivertRecv(_net, buf, (uint)buf.Length, out uint len, ref addr))
            {
                if (!_run) break;
                if (errs++ < 5) _log("WinDivertRecv(network) error " + Marshal.GetLastWin32Error());
                Thread.Sleep(10); continue;
            }
            Interlocked.Increment(ref _netSeen);
            R r = R.Pass;
            try { r = Handle(buf, (int)len, ref addr, addr.Outbound); } catch { }
            if (r != R.Drop) WinDivertNative.WinDivertSend(_net, buf, len, out _, ref addr);
        }
    }

    void FwdLoop()
    {
        var buf = new byte[65535];
        var addr = new WinDivertAddress();
        int errs = 0;
        while (_run)
        {
            if (!WinDivertNative.WinDivertRecv(_fwd, buf, (uint)buf.Length, out uint len, ref addr))
            {
                if (!_run) break;
                if (errs++ < 5) _log("WinDivertRecv(forward) error " + Marshal.GetLastWin32Error());
                Thread.Sleep(10); continue;
            }
            Interlocked.Increment(ref _fwdSeen);
            R r = R.Pass;
            try { r = Handle(buf, (int)len, ref addr, false); } catch { r = R.Pass; }

            if (r == R.Pass)
                WinDivertNative.WinDivertSend(_fwd, buf, len, out _, ref addr); // let it be forwarded as normal
            else if (r == R.Rewritten)
            {
                addr.MakeInboundNetwork();                 // deliver to the local stack
                if (_ifIdx > 0) { addr.IfIdx = (uint)_ifIdx; addr.SubIfIdx = 0; }
                WinDivertNative.WinDivertSend(_net, buf, len, out _, ref addr);
            }
        }
    }

    R Handle(byte[] b, int len, ref WinDivertAddress a, bool reply)
    {
        if (len < 28 || (b[0] >> 4) != 4) return R.Pass;
        if (b[9] == 17) { Interlocked.Increment(ref _quicDropped); return R.Drop; } // client UDP/443
        if (b[9] != 6 || len < 40) return R.Pass;

        int ihl = (b[0] & 0xF) * 4;
        if (len < ihl + 20) return R.Pass;

        uint src = BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(12));
        uint dst = BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(16));
        ushort sp = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(ihl));
        ushort dp = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(ihl + 2));
        byte flags = b[ihl + 13];

        if (!reply)
        {
            ulong k = Key(src, sp);
            bool syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
            if (syn)
            {
                long n = Interlocked.Increment(ref _syns);
                if (n <= 3) _log($"First captured connections: {Ip(src)}:{sp} -> {Ip(dst)}:{dp}");
                _map[k] = new Map { DstIp = dst, DstPort = dp, Last = Environment.TickCount64 };
            }
            else if (_map.TryGetValue(k, out var m)) m.Last = Environment.TickCount64;
            else return R.Pass; // never saw the SYN: leave untouched
            Interlocked.Increment(ref _clientPkts);
            BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(16), _gw);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(ihl + 2), _port);
        }
        else
        {
            if (!_map.TryGetValue(Key(dst, dp), out var m)) return R.Pass;
            m.Last = Environment.TickCount64;
            Interlocked.Increment(ref _replyPkts);
            BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(12), m.DstIp);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(ihl), m.DstPort);
        }
        WinDivertNative.WinDivertHelperCalcChecksums(b, (uint)len, ref a, 0);
        return R.Rewritten;
    }

    public void Dispose()
    {
        _run = false;
        _prune?.Dispose();
        if (_net != WinDivertNative.Invalid) { WinDivertNative.WinDivertClose(_net); _net = WinDivertNative.Invalid; }
        if (_fwd != WinDivertNative.Invalid) { WinDivertNative.WinDivertClose(_fwd); _fwd = WinDivertNative.Invalid; }
        _netThread?.Join(1000); _fwdThread?.Join(1000);
        _map.Clear();
    }
}
