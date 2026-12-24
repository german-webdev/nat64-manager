using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.ComponentModel;

namespace NAT64Manager;

// A private, uncached AAAA record for the one current voice endpoint.
// It never forwards queries, and is not registered as a Windows DNS server.
internal sealed class VoiceMap : IDisposable
{
    readonly UdpClient socket=new(AddressFamily.InterNetwork);
    readonly CancellationTokenSource stop=new();
    readonly Task work;
    internal int Port {get;}
    internal volatile string? Current;
    internal VoiceMap()
    {
        socket.ExclusiveAddressUse=true;
        socket.Client.Bind(new IPEndPoint(IPAddress.Loopback,0));
        Port=((IPEndPoint)socket.Client.LocalEndPoint!).Port;
        work=Serve();
    }
    internal static byte[]? Reply(byte[] q,string? ip)
    {
        if(q.Length<31 || q.Length>512 || (q[2]&0xf8)!=0 || q[4]!=0 || q[5]!=1 ||
           !q.AsSpan(12,19).SequenceEqual("\u0005voice\u0007invalid\0\0\u001c\0\u0001"u8))return null;
        bool valid=ip!=null && ip.StartsWith("104.29.",StringComparison.Ordinal)
            && IPAddress.TryParse(ip,out var address) && address.AddressFamily==AddressFamily.InterNetwork && address.ToString()==ip;
        byte[] response=new byte[valid?59:31];
        q.AsSpan(0,2).CopyTo(response);
        response[2]=0x81;response[3]=(byte)(valid?0x80:0x83);
        response[5]=1;
        q.AsSpan(12,19).CopyTo(response.AsSpan(12));
        if(valid){
            response[7]=1;
            byte[] rr=[192,12,0,28,0,1,0,0,0,0,0,16];
            rr.CopyTo(response,31);
            IPAddress.Parse("64:ff9b::"+ip).GetAddressBytes().CopyTo(response,43);
        }
        return response;
    }
    async Task Serve()
    {
        var ct=stop.Token;
        while(!ct.IsCancellationRequested)
        {
            try{
                var d=await socket.ReceiveAsync(ct);
                if(!IPAddress.IsLoopback(d.RemoteEndPoint.Address))continue;
                var r=Reply(d.Buffer,Current);
                if(r!=null)await socket.SendAsync(r,d.RemoteEndPoint,ct);
            }catch(OperationCanceledException){return;}
             catch(ObjectDisposedException){return;}
             catch(SocketException)when(!ct.IsCancellationRequested){await Task.Delay(20);}
        }
    }
    public void Dispose(){stop.Cancel();socket.Dispose();stop.Dispose();}
}

// Active-only IPv4 host routes. The key includes the TUN LUID, so cleanup never
// deletes a matching prefix on a different adapter, even after index reuse.
internal sealed class TunnelRoutes : IDisposable
{
    internal const string Name="NAT64 Tunnel";
    [StructLayout(LayoutKind.Explicit,Size=104)]
    internal struct Row
    {
        [FieldOffset(0)] public ulong Luid;
        [FieldOffset(8)] public uint Index;
        [FieldOffset(12)] public ushort Family;
        [FieldOffset(16)] public uint Ip;
        [FieldOffset(40)] public byte Length;
        [FieldOffset(44)] public ushort HopFamily;
        [FieldOffset(48)] public uint Hop;
        [FieldOffset(72)] public byte SiteLength;
        [FieldOffset(76)] public uint Valid;
        [FieldOffset(80)] public uint Preferred;
        [FieldOffset(84)] public uint Metric;
        [FieldOffset(88)] public int Protocol;
    }
    [DllImport("iphlpapi.dll")] static extern void InitializeIpForwardEntry(out Row row);
    [DllImport("iphlpapi.dll")] static extern uint CreateIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] static extern uint DeleteIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] static extern uint ConvertInterfaceIndexToLuid(uint index,out ulong luid);
    readonly Dictionary<string,Row> owned=new();
    readonly ulong luid;
    readonly int index;
    internal TunnelRoutes(int adapter)
    {
        if(adapter<=0 || adapter!=Engine.TunIndex())throw new InvalidOperationException("Адаптер не готов.");
        index=adapter;
        var err=ConvertInterfaceIndexToLuid((uint)adapter,out luid);
        if(err!=0 || luid==0)throw new Win32Exception((int)err);
    }
    internal static Row Make(string ip,ulong link)
    {
        _=Targets.Expand(ip,false);
        InitializeIpForwardEntry(out Row row);
        row.Luid=link;row.Family=row.HopFamily=2;
        row.Ip=BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes());
        row.Hop=BitConverter.ToUInt32(IPAddress.Parse("172.30.254.2").GetAddressBytes());
        row.Length=row.SiteLength=32;row.Valid=row.Preferred=uint.MaxValue;
        row.Metric=1;row.Protocol=3; // MIB_IPPROTO_NETMGMT
        return row;
    }
    void Remove(string ip)
    {
        var row=owned[ip];
        uint result=DeleteIpForwardEntry2(ref row);
        if(result!=0 && result!=1168)throw new Win32Exception((int)result);
        owned.Remove(ip);
    }
    internal void Update(HashSet<string> wanted,VoiceMap map,string? voice)
    {
        if(wanted.Count>256)throw new InvalidOperationException("Слишком много адресов.");
        if(Engine.TunIndex()!=index)throw new Exception("Изменился интерфейс туннеля.");
        foreach(var ip in owned.Keys.Except(wanted).ToArray())Remove(ip);
        map.Current=voice;
        int eth=Engine.Best("192.0.2.1");
        foreach(var ip in wanted.Except(owned.Keys).ToArray()){
            if(eth<=0 || Engine.Best(ip)!=eth)throw new Exception("У адреса уже есть другой путь. Запуск отменён.");
            var row=Make(ip,luid);
            uint result=CreateIpForwardEntry2(ref row);
            if(result!=0)throw new Win32Exception((int)result,"Маршрут "+ip+" • "+new Win32Exception((int)result).Message);
            owned[ip]=row;
        }
    }
    public void Dispose()
    {
        foreach(var ip in owned.Keys.ToArray()){
            try{Remove(ip);}catch(Win32Exception ex){Host.Log("Удаление маршрута • "+ex.Message);}
        }
    }
}
