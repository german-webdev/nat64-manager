using System.Text.Json;
namespace NAT64Manager;
internal static class Tests
{
    internal static int Run(){
        var output=new List<string>();
        void Expect(bool ok,string msg){if(!ok)throw new Exception(msg);output.Add("OK   "+msg);}
        void Reject(Action f,string msg){
            try{f();}catch(ArgumentException){output.Add("OK   "+msg);return;}
            catch(InvalidOperationException){output.Add("OK   "+msg);return;}
            throw new Exception(msg);
        }
        try{
            UpgradeTests.Run(Expect);
            var testFile=Path.Combine(AppContext.BaseDirectory,Guid.NewGuid().ToString("N")+".locktest");
            try{
                using var owner=new FileStream(testFile,FileMode.CreateNew,FileAccess.Write,FileShare.None);
                int retries=0;
                using var unlocked=Engine.WithSharingRetry(()=>File.OpenRead(testFile),n=>{retries=n;if(n==2)owner.Dispose();});
                Expect(retries==2,"Temporary exclusive file lock recovered on retry");
                try{Engine.Verify(testFile); throw new Exception("Invalid binary accepted");}
                catch(InvalidDataException){Expect(true,"Checksum enforced after file unlock");}
            }finally{if(File.Exists(testFile))File.Delete(testFile);}
            int tries=0;
            try{Engine.WithSharingRetry<int>(()=>{tries++;throw new FileNotFoundException();});}
            catch(FileNotFoundException){Expect(tries==1,"Missing files are not treated as locks");}
            var down=System.Net.NetworkInformation.OperationalStatus.Down;
            Expect(!Engine.BlocksName("NAT64 Tunnel","sing-tun Tunnel #2",53,down,false,0),"Ignore retired sing-tun interface without IPv4");
            Expect(Engine.BlocksName("NAT64 Tunnel","sing-tun Tunnel #2",53,System.Net.NetworkInformation.OperationalStatus.Up,false,0),"Never ignore active adapter");
            Expect(Engine.BlocksName("NAT64 Tunnel","sing-tun Tunnel #2",53,down,true,0),"Refuse bound IPv4");
            Expect(Engine.BlocksName("NAT64 Tunnel","sing-tun Tunnel #2",53,down,false,1),"Refuse assigned addresses");
            Expect(Engine.BlocksName("nat64 tunnel","Different",53,down,false,0),"Refuse foreign adapter");
            Engine.Verify(Engine.Core);Expect(true,"Core SHA256");
            foreach(string ip in new[]{"0.0.0.0","10.0.0.1","127.0.0.1","100.64.10.1","169.254.1.1","192.168.0.1","172.30.254.2","::1","224.1.1.1","1.1.1.123/32"})
                Reject(()=>Targets.Expand(ip,false),"Excluded "+ip);
            Reject(()=>Targets.Expand("0.0.0.0/0",true),"No default route");
            Reject(()=>Targets.Expand("8.8.8.0/23",true),"No wide ranges");
            Reject(()=>Targets.Expand("8.8.8.3/28",true),"Aligned subnet");
            const int port=50555;
            var idle=Targets.Config([],false,port);
            Expect(!idle.Contains("route_address") && idle.Contains("\"auto_route\":false"),"Idle without routes");
            Reject(()=>new Rule("domain","https://example.com").Normalize(),"No URL");
            Reject(()=>new Rule("domain","example.com","evil/dir.exe").Normalize(),"No process path");
            Reject(()=>new Policy([Rule.Voice,Rule.Voice]).Validate(),"No duplicate voice");
            Expect(new Rule("domain","GitHub.COM.").Normalize().Target=="github.com","Domain normalization");
            var list=Targets.Expand("8.8.8.0/24",true);
            Expect(list.Length==256 && list.Last()=="8.8.8.255","All subnet members");
            string line="[2026-01-01 12:34:56.001] [123] (udp_socket.cpp:11): TryConnect: ";
            string sample=line+"104.29.1.2:19234 valid\n";
            Expect(Targets.ParseVoice(sample)=="104.29.1.2","Voice log format");
            Expect(Targets.ParseVoice(sample+line+"10.0.0.8:19234 invalid")==null,"Do not reuse invalid destination");
            Expect(Targets.ParseVoice(line+"104.29.1.1:12345 wrong")==null,"Voice port");
            var voice=new Destination("104.29.1.2","Discord.exe",true);
            var app=new Destination("1.1.1.1","test.exe",false);
            var any=new Destination("1.1.1.1","",false);
            var json=Targets.Config([any,app],true,port);
            var root=JsonDocument.Parse(json).RootElement;
            var tun=root.GetProperty("inbounds")[0];
            Expect(tun.GetProperty("interface_name").GetString()=="NAT64 Tunnel" && !tun.GetProperty("auto_route").GetBoolean() && !tun.TryGetProperty("route_address",out _),"No automatic routes");
            Expect(tun.GetProperty("dns_mode").GetString()=="disabled" && !tun.GetProperty("strict_route").GetBoolean(),"DNS and strict route");
            Expect(root.GetProperty("route").GetProperty("rules")[0].TryGetProperty("process_name",out _),"Specific rules first");
            Expect(json.Contains("64:ff9b::1.1.1.1") && json.Contains("voice.invalid"),"Static and dynamic mapping");
            Reject(()=>Targets.Config(list.Select(ip=>new Destination(ip,"",false)).Append(app),false,port),"Cap target count");
            var row=TunnelRoutes.Make(voice.Ip,123);
            Expect(row.Length==32 && row.Luid==123 && row.Family==2 && row.HopFamily==2 &&
                new System.Net.IPAddress(BitConverter.GetBytes(row.Ip)).ToString()==voice.Ip &&
                new System.Net.IPAddress(BitConverter.GetBytes(row.Hop)).ToString()=="172.30.254.2","Isolated IP Helper /32");
            Reject(()=>TunnelRoutes.Make("0.0.0.0",123),"Reject unsafe route");
            using var map=new VoiceMap();
            using var client=new System.Net.Sockets.UdpClient();
            client.Client.ReceiveTimeout=2000;
            client.Connect(System.Net.IPAddress.Loopback,map.Port);
            byte[] query=[0,5,1,0,0,1,0,0,0,0,0,0,5,118,111,105,99,101,7,105,110,118,97,108,105,100,0,0,28,0,1];
            foreach(string? ip in new string?[]{null,voice.Ip,"104.29.2.3",null}){
                map.Current=ip;
                client.Send(query,query.Length);
                var peer=new System.Net.IPEndPoint(System.Net.IPAddress.Any,0);
                var reply=client.Receive(ref peer);
                Expect(ip==null?reply[3]==0x83:reply.Length==59 && reply[7]==1 &&
                    new System.Net.IPAddress(reply.AsSpan(43)).Equals(System.Net.IPAddress.Parse("64:ff9b::"+ip)),
                    "Local voice mapping "+(ip??"idle"));
            }
            query[13]=120;
            Expect(VoiceMap.Reply(query,voice.Ip)==null,"Unrelated names ignored");
            var job=Engine.CreateJob();
            try{
                foreach(var config in new[]{idle,Targets.Config([],true,map.Port),json,Targets.Config(list.Select(ip=>new Destination(ip,"",false)),true,port)}){
                    using var p=Engine.Spawn("check",config,job);
                    Expect(p.ExitCode==0,"sing-box check, bytes="+config.Length);
                }
            }finally{Engine.CloseHandle(job);}
            var path=Path.Combine(AppContext.BaseDirectory,Guid.NewGuid().ToString("N")+".test");
            try{
                Host.Save(path,Policy.Default);
                Host.Save(path,new Policy([Rule.Voice,new Rule("ip","1.1.1.1","Test.exe",false)]));
                var read=JsonSerializer.Deserialize<Policy>(File.ReadAllText(path))!.Validate();
                Expect(read.Rules.Length==2 && !read.Rules[1].Enabled && read.Rules[0]==Rule.Voice,"Atomic profile roundtrip");
            }finally{if(File.Exists(path))File.Delete(path);}
            using(var service=new ManagerService())Expect(service.ServiceName==Host.Name,"Service type loads (not registered)");
            output.Add("PASS "+output.Count);
            output.Add("Ethernet route selection (IPv4, NAT64) = "+Engine.EthernetOk());
            return 0;
        }catch(Exception e){output.Add(e.ToString());return 1;}
        finally{File.WriteAllLines(Path.Combine(AppContext.BaseDirectory,"test-results.log"),output);}
    }
}
