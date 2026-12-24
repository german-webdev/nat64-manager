using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;

namespace NAT64Manager;

internal static class Engine
{
    internal const string Hash="221A7ECB4E3CAA723F77976ED4E085D625F54D776D1425492AEEF4A90CB814D6";
    internal static bool InServiceFolder=>Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory).Equals(Host.Root,StringComparison.OrdinalIgnoreCase);
    internal static CoreRef Selected=>InServiceFolder?CoreRef.Installed:CoreRef.Bundled;
    internal static string Core=>InServiceFolder?Selected.InstalledPath:Path.Combine(AppContext.BaseDirectory,"core","sing-box.exe");
    // File scanners and other processes may temporarily hold an exclusive handle.
    internal static T WithSharingRetry<T>(Func<T> action,Action<int>? onRetry=null)
    {
        int[] delay=[80,160,320,640,1000,1000];
        for(int i=0;;i++){
            try{return action();}
            catch(Exception e) when(i<delay.Length && (e is IOException && (e.HResult & 0xFFFF) is 32 or 33 ||
                e is System.ComponentModel.Win32Exception {NativeErrorCode:32 or 33})){
                onRetry?.Invoke(i+1);Thread.Sleep(delay[i]);
            }
        }
    }
    internal static void Verify(string path,Action<int>? onRetry=null)
    {
        Selected.Verify(path,onRetry);
    }
    internal static Process Spawn(string mode,string config,IntPtr job=default, CoreRef? candidate=null,string? exe=null)
    {
        void ReportBusy(int n){if(job!=IntPtr.Zero && n==1)Host.Log("Повтор запуска • файл ядра временно занят");}
        exe??=Core;
        (candidate??Selected).Verify(exe,ReportBusy);
        var p=new Process{StartInfo=new ProcessStartInfo(exe,mode+" -c stdin"){
            WorkingDirectory=Path.GetDirectoryName(exe)!,UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardInput=true,StandardInputEncoding=new UTF8Encoding(false),
            RedirectStandardError=true,RedirectStandardOutput=true
        }};
        var error=new StringBuilder();
        try{
            p.ErrorDataReceived+=(_,e)=>{if(e.Data!=null && error.Length<1200)error.AppendLine(e.Data);};
            WithSharingRetry(p.Start,ReportBusy);
            if(job!=IntPtr.Zero && !AssignProcessToJobObject(job,p.Handle))throw new Exception("Не удалось привязать ядро к службе.");
            p.BeginErrorReadLine();p.BeginOutputReadLine();
            p.StandardInput.Write(config);p.StandardInput.Close();
            if(mode=="check"){
                if(!p.WaitForExit(10000))throw new System.TimeoutException("Таймаут проверки sing-box.");
                p.WaitForExit();
                if(p.ExitCode!=0)throw new InvalidDataException("sing-box check: "+error);
            }
            return p;
        }catch{Stop(p);throw;}
    }
    internal static void Stop(Process? p)
    {
        if(p==null)return;
        try{if(!p.HasExited){p.Kill();p.WaitForExit(4000);}}catch(InvalidOperationException){}finally{p.Dispose();}
    }

    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION, Win64. Do not orphan the TUN after a crash.
    internal static IntPtr CreateJob()
    {
        IntPtr job=CreateJobObject(IntPtr.Zero,null);
        byte[] limits=new byte[144];
        BitConverter.GetBytes(0x2000).CopyTo(limits,16);
        if(job==IntPtr.Zero || !SetInformationJobObject(job,9,limits,(uint)limits.Length)){
            if(job!=IntPtr.Zero)CloseHandle(job);
            throw new Exception("Нет изолированного задания для sing-box.");
        }
        return job;
    }
    [DllImport("kernel32.dll")] static extern IntPtr CreateJobObject(IntPtr sa,string? name);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job,int kind,byte[] buffer,uint size);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll")] internal static extern bool CloseHandle(IntPtr handle);
    [DllImport("iphlpapi.dll")] static extern uint GetBestInterfaceEx(byte[] address,out uint index);
    internal static int Best(string address)
    {
        var ip=IPAddress.Parse(address);
        bool v6=ip.AddressFamily==AddressFamily.InterNetworkV6;
        byte[] a=new byte[v6?28:16];
        a[0]=(byte)ip.AddressFamily;
        ip.GetAddressBytes().CopyTo(a,v6?8:4);
        return GetBestInterfaceEx(a,out uint idx)==0?(int)idx:-1;
    }
    internal static bool EthernetOk()
    {
        var nic=NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>n.Name=="Ethernet" && n.OperationalStatus==OperationalStatus.Up);
        if(nic==null)return false;
        var props=nic.GetIPProperties();
        return props.GetIPv4Properties()?.Index==Best("192.0.2.1") &&
               props.GetIPv6Properties()?.Index==Best("64:ff9b::c000:201");
    }
    internal static bool BlocksName(string name,string description,int type,OperationalStatus status,bool ipv4,int addresses)
    {
        if(!string.Equals(name,TunnelRoutes.Name,StringComparison.OrdinalIgnoreCase))return false;
        // The Windows interface table keeps old sing-tun records after a session ends.
        bool stale=type==53 && status is OperationalStatus.Down or OperationalStatus.NotPresent
            && !ipv4 && addresses==0 &&
            (description=="sing-tun Tunnel" || description.StartsWith("sing-tun Tunnel #",StringComparison.Ordinal));
        return !stale;
    }
    internal static void CheckAdapter()
    {
        foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()){
            var addresses=nic.GetIPProperties().UnicastAddresses;
            if(addresses.Any(u=>u.Address.ToString() is "172.30.254.1" or "172.30.254.2"))
                throw new InvalidOperationException("Адрес TUN занят • "+nic.Name);
            if(BlocksName(nic.Name,nic.Description,(int)nic.NetworkInterfaceType,nic.OperationalStatus,
               nic.Supports(NetworkInterfaceComponent.IPv4),addresses.Count))
                throw new InvalidOperationException($"Имя TUN занято • {nic.Description} ({nic.OperationalStatus})");
        }
    }
    internal static int TunIndex()
    {
        var tun=NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>n.Name==TunnelRoutes.Name && n.OperationalStatus==OperationalStatus.Up);
        if(tun==null || !tun.Supports(NetworkInterfaceComponent.IPv4))return -1;
        var props=tun.GetIPProperties();
        if(!props.UnicastAddresses.Any(u=>u.Address.ToString()=="172.30.254.1"))return -1;
        return props.GetIPv4Properties()?.Index??-1;
    }
    internal static bool Running(string name)
    {
        var ps=Process.GetProcessesByName(name);
        foreach(var p in ps)p.Dispose();
        return ps.Length>0;
    }
}

internal sealed class ManagerService : ServiceBase
{
    readonly CancellationTokenSource cancel=new();
    Task? work;
    internal ManagerService(){ServiceName=Host.Name;CanShutdown=true;AutoLog=false;}
    protected override void OnStart(string[] args)
    {
        Engine.Verify(Engine.Core);
        work=Task.Run(()=>Loop(cancel.Token));
    }
    protected override void OnStop(){cancel.Cancel();work?.Wait(22000);}
    protected override void OnShutdown()=>OnStop();

    static async Task Loop(CancellationToken token)
    {
        string? active=null,lastState=null;
        Process? child=null;
        IntPtr job=IntPtr.Zero;
        var nextDns=DateTime.MinValue;
        var resolved=new List<Destination>();
        string unresolved="", lastConfig="";
        DateTime watch=DateTime.UtcNow.AddMinutes(-3);
        TunnelRoutes? routes=null;
        using var map=new VoiceMap();
        var applied=new HashSet<string>();
        var tracker=new VoiceTracker();
        string coreVersion=Engine.Selected.Version;
        DateTime published=DateTime.MinValue;
        void Report(string status,int count,bool changed){
            if(!changed && (DateTime.UtcNow-published).TotalSeconds<5)return;
            try{Host.Publish(new(Host.VersionLabel,coreVersion,Environment.ProcessId,status,count));published=DateTime.UtcNow;}
            catch(IOException){}catch(UnauthorizedAccessException){}
        }
        void Halt(){
            routes?.Dispose();routes=null;map.Current=null;applied.Clear();
            var p=child;child=null;active=null;Engine.Stop(p);
        }
        void State(string s,string status="ready",int count=0){
            Report(status,count,lastState!=s);
            if(lastState==s)return;
            Host.Log(s);
            lastState=s;
        }
        try{
            job=Engine.CreateJob();
            while(!token.IsCancellationRequested)
            {
                int delay=1200;
                try{
                    if(child!=null && child.HasExited)throw new Exception("Ядро завершилось с кодом "+child.ExitCode);
                    bool vpn=Engine.Running("v2rayN");
                    if(vpn || !Engine.EthernetOk()){
                        Halt();
                        State(vpn?"Пауза • запущен v2rayN":"Пауза • нет основного пути через Ethernet","paused");
                        await Task.Delay(2500,token);continue;
                    }
                    var text=File.ReadAllText(Host.Config);
                    var rules=JsonSerializer.Deserialize<Policy>(text)!.Validate().Rules.Where(r=>r.Enabled).ToArray();
                    if(lastConfig!=text || DateTime.UtcNow>=nextDns){
                        var tmp=new List<Destination>();
                        var failed=new List<string>();
                        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
                        timeout.CancelAfter(6000);
                        foreach(var rule in rules.Where(r=>r.Type!="voice")){
                            string[] ips;
                            if(rule.Type=="domain"){
                                try{
                                    ips=(await Dns.GetHostAddressesAsync(rule.Target+".",AddressFamily.InterNetwork,timeout.Token))
                                        .Where(Targets.Public).Select(a=>a.ToString()).Distinct().ToArray();
                                }catch(Exception e)when(e is SocketException or OperationCanceledException){ips=[];}
                                if(ips.Length==0)failed.Add(rule.Target);
                            }else ips=Targets.Expand(rule.Target,rule.Type=="cidr");
                            tmp.AddRange(ips.Select(ip=>new Destination(ip,rule.Process,false)));
                        }
                        token.ThrowIfCancellationRequested();
                        if(Engine.Running("v2rayN")){Halt();continue;}
                        unresolved=failed.Count>0?" • нет IPv4 у "+string.Join(", ",failed):"";
                        resolved=tmp;nextDns=DateTime.UtcNow.AddSeconds(60);lastConfig=text;
                    }
                    var entries=resolved.Select(d=>d.Ip).ToHashSet();
                    bool voice=rules.Any(r=>r.Type=="voice");
                    string? voiceIP=null;
                    if(voice && Engine.Running("Discord")){
                        voiceIP=tracker.Read(File.ReadAllText(Host.DiscordPath).Trim(),watch);
                        if(voiceIP==null)delay=450;
                        if(voiceIP!=null)entries.Add(voiceIP);
                    }else {tracker.Reset();watch=DateTime.UtcNow;}
                    var cfg=Targets.Config(resolved,voice,map.Port);
                    if(active!=cfg){
                        var t=Stopwatch.StartNew();
                        using var check=Engine.Spawn("check",cfg,job);
                        bool replacing=child!=null;
                        Halt();
                        if(replacing)await Task.Delay(500,token);
                        if(Engine.Running("v2rayN") || !Engine.EthernetOk())continue;
                        Engine.CheckAdapter();
                        child=Engine.Spawn("run",cfg,job);
                        active=cfg;
                        for(int i=0;i<60 && !child.HasExited && Engine.TunIndex()<=0;i++)await Task.Delay(100,token);
                        if(child.HasExited || !Engine.EthernetOk())throw new Exception("Ошибка запуска туннеля.");
                        routes=new TunnelRoutes(Engine.TunIndex());
                        Host.Log($"Адаптер готов • {TunnelRoutes.Name} • {t.ElapsedMilliseconds} мс");
                    }
                    var update=Stopwatch.StartNew();
                    bool changed=!applied.SetEquals(entries) || map.Current!=voiceIP;
                    if(changed){
                        routes!.Update(entries,map,voiceIP);
                        applied=entries;
                    }
                    int idx=Engine.TunIndex();
                    if(idx<=0 || child==null || child.HasExited || !Engine.EthernetOk() || entries.Any(ip=>Engine.Best(ip)!=idx))
                        throw new Exception("Не подтверждены точечные маршруты. Адаптер остановлен.");
                    if(changed)Host.Log($"Обновление маршрутов • {update.ElapsedMilliseconds} мс");
                    if(entries.Count==0)
                        State("Туннель готов • активных маршрутов нет"+unresolved);
                    else
                        State($"Маршруты активны • {entries.Count} IPv4"+(voiceIP!=null?" • Discord "+voiceIP:"")+unresolved,"ready",entries.Count);
                }
                catch(OperationCanceledException)when(token.IsCancellationRequested){break;}
                catch(Exception e){
                    Halt();
                    bool locked=e is IOException && (e.HResult & 0xffff) is 32 or 33 ||
                        e is System.ComponentModel.Win32Exception {NativeErrorCode:32 or 33};
                    State(locked?"Ошибка • файл ядра занят, запуск будет повторён":"Ошибка • "+e.Message,"error");
                    delay=locked?1200:10000;
                }
                await Task.Delay(delay,token);
            }
        }catch(OperationCanceledException)when(token.IsCancellationRequested){}
        finally{
            try{Halt();}finally{if(job!=IntPtr.Zero)Engine.CloseHandle(job);}
            Report("stopped",0,true);Host.Log("Адаптер отключён");
        }
    }
}
