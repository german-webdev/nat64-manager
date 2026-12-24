using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NAT64Manager;
internal static class UpgradeTests
{
    static void RemoveTestFolder(string path){
        // Virus scanners can keep freshly deleted files pending for a short time.
        for(int i=0;;i++){
            try{Directory.Delete(path);return;}
            catch(IOException e)when(i<10 && (e.HResult & 65535) is 32 or 145){Thread.Sleep(120);}
        }
    }
    internal static void Run(Action<bool,string> expect){
        expect(MainWindow.Plan(true,true,false,true)=="manager","New UI first, resume components after relaunch");
        expect(MainWindow.Plan(false,true,false,true)=="both","Joint upgrade with one elevation");
        expect(MainWindow.Plan(false,true,false,false)=="upgrade","Service only");
        expect(MainWindow.Plan(false,false,true,true)=="core","Core only");
        expect(MainWindow.Plan(false,false,true,false)=="none","Current software skips elevation");
        expect(MainWindow.Plan(false,false,false,true)=="none","Do not install an absent service on update");
        string dir=Directory.CreateTempSubdirectory("ManagerChecks-").FullName;
        string path=Path.Combine(dir,"events.log");
        string log1="[2026-01-01 10:00:00.000] [101] (udp_socket.cpp:116): TryConnect: 104.29.1.20:19322 with ssrc: 1\n";
        string log2=log1.Replace("101","102").Replace("104.29.1.20","104.29.2.30");
        string close="[2026-01-01 10:05:00.000] [101] (udp_socket.cpp:563): Disconnect\n";
        try{
            var tracker=new VoiceTracker();
            DateTime now=DateTime.UtcNow;
            string noise=string.Concat(Enumerable.Repeat(new string('x',249)+"\n",1400));
            File.WriteAllText(path,log1);
            expect(tracker.Read(path,now)=="104.29.1.20","Transport picked up");
            File.AppendAllText(path,noise);
            expect(tracker.Read(path,now)=="104.29.1.20","350 KB without TryConnect does not remove live route");
            expect(new VoiceTracker().Read(path,now)=="104.29.1.20","Reconstruct active session after service restart");
            File.AppendAllText(path,log2[..62]);
            expect(tracker.Read(path,now)=="104.29.1.20","Incomplete record ignored");
            File.AppendAllText(path,log2[62..]+close);
            expect(tracker.Read(path,now)=="104.29.2.30","Disconnect on old thread does not clear new endpoint");
            File.WriteAllText(path,noise[..1250]);
            expect(tracker.Read(path,now)=="104.29.2.30","Log rollover preserves current socket");
            File.AppendAllText(path,close.Replace("101","102"));
            expect(tracker.Read(path,now)==null,"Explicit disconnect drops route");
            File.WriteAllText(path,log1+noise+log2);
            expect(tracker.Read(path,now)=="104.29.2.30","Handle rewritten file larger than previous");
            File.AppendAllText(path,log2.Replace("104.29.2.30","10.0.0.1"));
            expect(tracker.Read(path,now)==null,"Unsupported endpoint cannot inherit old mapping");
            tracker.Reset();
            File.WriteAllText(path,log2);
            expect(tracker.Read(path,now.AddHours(1))==null,"Do not replay stale file from previous app");
            var sequence=new List<string>();
            void Run(bool on,bool fail=false){
                sequence.Clear();
                Host.Transaction(on,()=>sequence.Add("stop"),()=>sequence.Add("swap"),
                    ()=>{sequence.Add("start");if(fail)throw new IOException();},
                    ()=>sequence.Add("undo"),()=>sequence.Add("resume"));
            }
            Run(true);expect(string.Join(',',sequence)=="stop,swap,start","Running service restarted automatically");
            Run(false);expect(string.Join(',',sequence)=="swap","Stopped service stays stopped");
            try{Run(true,true);}catch(Exception e)when(e.InnerException is IOException){}
            expect(string.Join(',',sequence)=="stop,swap,start,stop,undo,resume","Failed startup restores and restarts previous component");
            string name="sing-box-1.14.11-windows-amd64";
            using var buf=new MemoryStream();
            using(var zip=new ZipArchive(buf,ZipArchiveMode.Create,true)){
                zip.CreateEntry("../not-installed");
                using var f=zip.CreateEntry(name+"/sing-box.exe").Open();f.Write("demo"u8);
            }
            byte[] data=buf.ToArray();
            string sha=Convert.ToHexString(SHA256.HashData(data));
            string json=JsonSerializer.Serialize(new{tag_name="v1.14.11",draft=false,prerelease=false,
                assets=new[]{new{name=name+".zip",size=data.Length,digest="sha256:"+sha,
                browser_download_url="https://github.com/SagerNet/sing-box/releases/download/v1.14.11/"+name+".zip"}}});
            var rel=CoreUpdate.Parse(json);
            void Block(Action act,string what){
                try{act();}catch(InvalidDataException){expect(true,what);return;}
                throw new Exception("Accepted "+what);
            }
            Block(()=>CoreUpdate.Parse(json.Replace("github.com","example.org")),"Reject substituted download URL");
            Block(()=>CoreUpdate.Parse(json.Replace("false","true")),"Reject draft/pre-release");
            Block(()=>CoreUpdate.Parse(json.Replace(sha,"")),"Reject missing GitHub digest");
            Block(()=>CoreUpdate.Unpack(rel with {Digest=new string('0',64)},data,dir),"Reject corrupt ZIP before opening");
            var candidate=CoreUpdate.Unpack(rel,data,dir);
            expect(candidate.Hash==Convert.ToHexString(SHA256.HashData("demo"u8)) && Directory.GetFiles(dir).Length==2,"Only named executable extracted");
            File.WriteAllText(path,JsonSerializer.Serialize(candidate));
            expect(CoreRef.Read(path)==candidate,"Manifest roundtrip");
            File.WriteAllText(path,JsonSerializer.Serialize(candidate with {Version="../test"}));
            Block(()=>CoreRef.Read(path),"No paths in version fields");
            var exe=Path.Combine(dir,"sing-box.exe");
            candidate.Verify(exe);File.AppendAllText(exe,"x");
            Block(()=>candidate.Verify(exe),"Verify installed binary on launch");
            var ownName="NAT64Manager-"+Host.VersionLabel+"-win-x64.zip";
            using var ui=new MemoryStream();
            using(var zip=new ZipArchive(ui,ZipArchiveMode.Create,true)){
                foreach(var component in AppUpdate.Files)zip.CreateEntryFromFile(Path.Combine(AppContext.BaseDirectory,component),component);
            }
            var binary=ui.ToArray();
            var release=CoreUpdate.Parse(JsonSerializer.Serialize(new{tag_name="v"+Host.VersionLabel,draft=false,prerelease=false,
                assets=new[]{new{name=ownName,size=binary.Length,digest="sha256:"+Convert.ToHexString(SHA256.HashData(binary)),
                    browser_download_url="https://github.com/"+CoreUpdate.ManagerRepo+"/releases/download/v"+Host.VersionLabel+"/"+ownName}}}),true);
            var appFolder=Directory.CreateDirectory(Path.Combine(dir,"stage")).FullName;
            var target=Directory.CreateDirectory(Path.Combine(dir,"app")).FullName;
            var previous=Path.Combine(dir,"previous");
            try{
                Block(()=>AppUpdate.Unpack(release with {Size=1},binary,appFolder),"Manager rejects wrong archive size");
                AppUpdate.Unpack(release,binary,appFolder);
                foreach(var component in AppUpdate.Files)File.WriteAllText(Path.Combine(target,component),"before");
                try{AppUpdate.Swap(appFolder,target,previous,()=>throw new IOException());}catch(IOException){}
                expect(AppUpdate.Files.All(name=>File.ReadAllText(Path.Combine(target,name))=="before"),"Portable update rolls back if launch fails");
                AppUpdate.Swap(appFolder,target,previous,()=>{});
                expect(AppUpdate.Files.All(name=>File.ReadAllBytes(Path.Combine(target,name)).SequenceEqual(File.ReadAllBytes(Path.Combine(appFolder,name)))),"Portable manager package and swap");
            }finally{
                foreach(var d in new[]{appFolder,target,previous}){
                    if(!Directory.Exists(d))continue;
                    foreach(var component in AppUpdate.Files){
                        Engine.WithSharingRetry(()=>{File.Delete(Path.Combine(d,component));File.Delete(Path.Combine(d,component+".new"));return true;});
                    }
                    RemoveTestFolder(d);
                }
            }
            var other=Targets.Config([new Destination("1.1.1.1","Example.exe",false)],true,50555);
            var custom=JsonDocument.Parse(other).RootElement.GetProperty("route").GetProperty("rules")[0];
            expect(custom.GetProperty("process_name")[0].GetString()=="Example.exe" &&
                custom.GetProperty("network").GetArrayLength()==2,"Non-Discord app constrained to TCP and UDP");
        }finally{
            File.Delete(path);File.Delete(Path.Combine(dir,"sing-box.exe"));RemoveTestFolder(dir);
        }
    }
}
