using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NAT64Manager;

public record Rule(string Type, string Target, string Process = "", bool Enabled = true)
{
    public static Rule Voice => new("voice","Discord Voice","Discord.exe");
    public string Category => Type switch {"voice"=>"Голос • UDP", "domain"=>"Домен","ip"=>"IPv4",_=>"Подсеть"};
    public string Scope => Process=="" ? "Все приложения" : Process;
    public string Caption => Type=="voice" ? "Автовыбор сервера" : Category;
    public Rule Normalize()
    {
        if(Type=="voice") return Voice with{Enabled=Enabled};
        string app=Process.Trim(), name=Target.Trim();
        if(app!="" && !Regex.IsMatch(app,@"^[\p{L}0-9_][\p{L}0-9._ +()-]{0,88}\.exe$", RegexOptions.IgnoreCase))
            throw new ArgumentException("Введите имя процесса с расширением .exe без пути.");
        if(Type=="domain")
        {
            name=new IdnMapping().GetAscii(name.TrimEnd('.')).ToLowerInvariant();
            if(name.Length>253 || !name.Contains('.') || IPAddress.TryParse(name,out _) ||
                name.Split('.').Any(p=>!Regex.IsMatch(p,@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")))
                throw new ArgumentException("Укажите точное имя сайта без https://, пути и звёздочек.");
        }
        else if(Type=="ip" || Type=="cidr") _=Targets.Expand(name,Type=="cidr");
        else throw new ArgumentException("Неизвестный вид правила.");
        return new(Type,name,app,Enabled);
    }
}
public record Policy(Rule[] Rules)
{
    public static Policy Default => new([Rule.Voice]);
    public Policy Validate()
    {
        if(Rules.Length>48) throw new ArgumentException("Допускается до 48 правил.");
        var list=Rules.Select(r=>r.Normalize()).ToArray();
        if(list.GroupBy(r=>$"{r.Type}|{r.Target}|{r.Process}",StringComparer.OrdinalIgnoreCase).Any(g=>g.Count()>1))
            throw new ArgumentException("Такое правило уже есть.");
        if(list.Where(r=>r.Enabled && r.Type is "ip" or "cidr").Sum(r=>Targets.Expand(r.Target,r.Type=="cidr").Length)>256)
            throw new ArgumentException("Лимит профиля — 256 отдельных IPv4-адресов.");
        return new(list);
    }
}
internal record Destination(string Ip,string Process,bool Voice);

internal static class Targets
{
    internal static bool Public(IPAddress ip)
    {
        if(ip.AddressFamily!=AddressFamily.InterNetwork) return false;
        var a=ip.GetAddressBytes();
        return a[0] is not (0 or 10 or 127 or >=224)
            && !(a[0]==100 && a[1] is >=64 and <=127)
            && !(a[0]==169 && a[1]==254) && !(a[0]==172 && a[1] is >=16 and <=31)
            && !(a[0]==192 && (a[1]==168 || a[1]==0 && a[2] is 0 or 2 || a[1]==88 && a[2]==99))
            && !(a[0]==198 && (a[1] is 18 or 19 || a[1]==51 && a[2]==100))
            && !(a[0]==203 && a[1]==0 && a[2]==113);
    }

    internal static string[] Expand(string target,bool cidr)
    {
        var p=target.Split('/');
        int bits=32;
        if(p.Length!=(cidr?2:1) || !IPAddress.TryParse(p[0],out var ip) || ip.ToString()!=p[0] || !Public(ip))
            throw new ArgumentException("Нужен публичный IPv4. Локальные и служебные адреса исключены.");
        if(cidr && (!int.TryParse(p[1],out bits) || bits<24 || bits>32 || p[1]!=bits.ToString()))
            throw new ArgumentException("Допускаются подсети от /24 до /32.");
        var b=ip.GetAddressBytes();
        int n=1<<(32-bits);
        if(b[3]%n!=0) throw new ArgumentException("Укажите первый адрес подсети.");
        var result=new string[n];
        for(int i=0;i<n;i++){result[i]=new IPAddress(b).ToString();b[3]++;}
        return result;
    }

    internal static string? ParseVoice(string text)
    {
        foreach(string line in text.Split('\n').Reverse())
        {
            if(!line.Contains("TryConnect: ",StringComparison.Ordinal) || !line.Contains("(udp_socket.cpp:"))continue;
            var m=Regex.Match(line,@"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+\] \[\d+\] \(udp_socket\.cpp:\d+\): TryConnect: (104\.29\.\d{1,3}\.\d{1,3}):19\d{3}(\s|$)");
            return m.Success && IPAddress.TryParse(m.Groups[1].Value,out var ip) && ip.ToString()==m.Groups[1].Value ? ip.ToString():null;
        }
        return null;
    }
    internal static string Config(IEnumerable<Destination> entries,bool voice,int port)
    {
        if(port<1 || port>65535)throw new ArgumentException("Неверный порт сопоставления адресов.");
        var dest=entries.Distinct().OrderBy(x=>x.Process=="").ThenBy(x=>x.Ip).ThenBy(x=>x.Process).ToArray();
        if(dest.Select(x=>x.Ip).Distinct().Count()>256)throw new InvalidOperationException("Слишком много адресов.");
        var rules=new List<object>();
        foreach(var d in dest){
            if(d.Voice)throw new ArgumentException("Голосовой адрес задаётся динамически.");
            _=Expand(d.Ip,false);
            var r=new Dictionary<string,object>{
                ["ip_cidr"]=new[]{d.Ip+"/32"},["action"]="route",["outbound"]="nat64",
                ["override_address"]="64:ff9b::"+d.Ip,["network"]=new[]{"tcp","udp"}};
            if(d.Process!="")r["process_name"]=new[]{d.Process};
            rules.Add(r);
        }
        if(voice){
            // A static host scoped to a different process must never be redirected to another voice server.
            var overlap=dest.Where(d=>d.Ip.StartsWith("104.29.",StringComparison.Ordinal)).Select(d=>d.Ip+"/32").Distinct().ToArray();
            if(overlap.Length>0)rules.Add(new {ip_cidr=overlap,action="route",outbound="direct"});
            rules.Add(new {network="udp",process_name=new[]{"Discord.exe"},ip_cidr=new[]{"104.29.0.0/16"},
                action="route",outbound="voice",override_address="voice.invalid"});
        }
        return JsonSerializer.Serialize(new{
            log=new{level="warn",timestamp=true},
            dns=new{servers=new[]{new{type="udp",tag="mapping",server="127.0.0.1",server_port=port}},
                disable_cache=true,strategy="ipv6_only"},
            inbounds=new[]{new{type="tun",interface_name=TunnelRoutes.Name,address=new[]{"172.30.254.1/30"},mtu=1280,
                auto_route=false,strict_route=false,dns_mode="disabled",stack="mixed"}},
            outbounds=new object[]{new{type="direct",tag="direct",bind_interface="Ethernet"},
                new{type="direct",tag="nat64",bind_interface="Ethernet"},
                new{type="direct",tag="voice",bind_interface="Ethernet",
                    domain_resolver=new{server="mapping",strategy="ipv6_only",disable_cache=true}}},
            route=new{rules,final="direct"}
        });
    }
}
