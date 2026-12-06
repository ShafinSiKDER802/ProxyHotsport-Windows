using System.Runtime.InteropServices;
namespace HotspotProxy;

[StructLayout(LayoutKind.Explicit, Size = 80)]
public struct WinDivertAddress
{
    [FieldOffset(0)] public long Timestamp;
    [FieldOffset(8)] public uint Flags;      // Layer:8 Event:8 Sniffed:1 Outbound:1 Loopback:1 Impostor:1 IPv6:1 IPCsum:1 TCPCsum:1 UDPCsum:1
    [FieldOffset(12)] public uint Reserved2;
    [FieldOffset(16)] public uint IfIdx;
    [FieldOffset(20)] public uint SubIfIdx;
    public bool Outbound => (Flags & (1u << 17)) != 0;
    /// <summary>Make this address describe an inbound NETWORK-layer packet (used to inject forwarded packets locally).</summary>
    public void MakeInboundNetwork() { Flags &= ~0xFFFFu; Flags &= ~(1u << 17); }
}

static class WinDivertNative
{
    const string Dll = "WinDivert.dll";
    public static readonly IntPtr Invalid = new(-1);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertRecv(IntPtr h, byte[] packet, uint packetLen, out uint recvLen, ref WinDivertAddress addr);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertSend(IntPtr h, byte[] packet, uint packetLen, out uint sendLen, ref WinDivertAddress addr);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern bool WinDivertHelperCalcChecksums(byte[] packet, uint packetLen, ref WinDivertAddress addr, ulong flags);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertClose(IntPtr h);
}
