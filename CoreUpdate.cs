using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace NAT64Manager;

// A service-side reference always points inside the protected installation directory.
internal sealed record CoreRef(string Version,string Hash)
{
    internal static readonly CoreRef Bundled=new("1.14.11",Engine.Hash);
    internal static readonly CoreRef Legacy=new("1.14.10","60B7336156E510111D69EBE58A82D3CEF4F96450EE1C4AA65927BD2C4BF4F663");
    internal static string DirectoryPath=>Path.Combine(Host.Root,"core");
    internal static string Manifest=>Path.Combine(DirectoryPath,"active.json");
    internal static CoreRef Installed=>File.Exists(Manifest)?Read(Manifest):Legacy;
    internal static CoreRef Current=>Host.Installed?Installed:Bundled;
    internal static CoreRef Read(string manifest){
        var r=JsonSerializer.Deserialize<CoreRef>(File.ReadAllText(manifest))!;
        if(!CoreUpdate.ValidVersion(r.Version)||r.Hash.Length!=64||!r.Hash.All(Uri.IsHexDigit))
            throw new InvalidDataException("Повреждены сведения о ядре.");
        return r;
    }
    internal string Under(string dir)=>Path.Combine(dir,this==Legacy?"":Version+"-"+Hash,"sing-box.exe");
    internal string InstalledPath=>Under(DirectoryPath);
    internal void Verify(string path, Action<int>? retry=null){
        using var s=Engine.WithSharingRetry(()=>File.OpenRead(path),retry);
        if(!Convert.ToHexString(SHA256.HashData(s)).Equals(Hash,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Контрольная сумма sing-box "+Version+" не совпадает.");
    }
}

internal record Release(string Version,string Archive,string Digest,long Size);
internal static class CoreUpdate
{
    internal const string ManagerRepo="german-webdev/nat64-manager";
    const long MaxArchive=96L*1024*1024, MaxBinary=240L*1024*1024;
    internal static bool ValidVersion(string v)=>Version.TryParse(v,out var n) &&
        n.Build>=0 && n.Revision<0 && n.ToString(3)==v;
    internal static Release Parse(string json,bool manager=false){
        using var doc=JsonDocument.Parse(json);
        var root=doc.RootElement;
        string tag=root.GetProperty("tag_name").GetString()!;
        if(!tag.StartsWith('v') || !ValidVersion(tag[1..]) || root.GetProperty("draft").GetBoolean() ||
           root.GetProperty("prerelease").GetBoolean())throw new InvalidDataException("Нужен стабильный выпуск.");
        string name=manager?$"NAT64Manager-{tag[1..]}-win-x64.zip":"sing-box-"+tag[1..]+"-windows-amd64.zip";
        var list=root.GetProperty("assets").EnumerateArray().Where(a=>a.GetProperty("name").GetString()==name).ToArray();
        if(list.Length!=1)throw new InvalidDataException("Нет однозначной сборки Windows x64.");
        var file=list[0];
        var digest=file.GetProperty("digest").GetString()??"";
        var size=file.GetProperty("size").GetInt64();
        var repo=manager?ManagerRepo:"SagerNet/sing-box";
        var url="https://github.com/"+repo+"/releases/download/"+tag+"/"+name;
        if(file.GetProperty("browser_download_url").GetString()!=url || size is <=0 or >MaxArchive ||
           digest.Length!=71 || !digest.StartsWith("sha256:",StringComparison.Ordinal) || !digest[7..].All(Uri.IsHexDigit))
            throw new InvalidDataException("GitHub не подтвердил адрес, размер или SHA-256 архива.");
        return new(tag[1..],url,digest[7..],size);
    }
    static HttpClient Client(int secs){
        var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false}){Timeout=TimeSpan.FromSeconds(secs)};
        http.DefaultRequestHeaders.UserAgent.ParseAdd("NAT64Manager/"+Host.VersionLabel);
        http.MaxResponseContentBufferSize=MaxArchive;
        return http;
    }
    internal static async Task<Release> Latest(bool manager=false){
        using var http=Client(18);
        var repo=manager?ManagerRepo:"SagerNet/sing-box";
        return Parse(await http.GetStringAsync($"https://api.github.com/repos/{repo}/releases/latest").ConfigureAwait(false),manager);
    }
    internal static async Task<byte[]> Download(Release r){
        using var http=Client(120);
        var uri=new Uri(r.Archive);
        for(int i=0;i<4;i++){
            using var response=await http.GetAsync(uri).ConfigureAwait(false);
            if((int)response.StatusCode is >=300 and <400 && response.Headers.Location is { } location){
                uri=new Uri(uri,location);
                if(uri.Scheme!="https" || !uri.IsDefaultPort || uri.UserInfo!="" ||
                   uri.Host is not ("release-assets.githubusercontent.com" or "objects.githubusercontent.com" or "github.com"))
                    throw new InvalidDataException("Неизвестный адрес загрузки GitHub.");
                continue;
            }
            if(response.StatusCode!=HttpStatusCode.OK)throw new IOException($"GitHub вернул HTTP {(int)response.StatusCode}.");
            return await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
        }
        throw new IOException("Слишком много перенаправлений.");
    }
    internal static CoreRef Unpack(Release r,byte[] data,string folder){
        if(!ValidVersion(r.Version)||data.LongLength!=r.Size || data.LongLength>MaxArchive ||
            !Convert.ToHexString(SHA256.HashData(data)).Equals(r.Digest,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Размер или SHA-256 архива не совпадает с GitHub.");
        using var zip=new ZipArchive(new MemoryStream(data),ZipArchiveMode.Read);
        var name="sing-box-"+r.Version+"-windows-amd64/sing-box.exe";
        var files=zip.Entries.Where(e=>e.FullName==name).ToArray();
        if(files.Length!=1 || files[0].Length is <=0 or >MaxBinary)throw new InvalidDataException("Неверная структура архива sing-box.");
        using var src=files[0].Open();
        using var dest=new FileStream(Path.Combine(folder,"sing-box.exe"),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
        byte[] buffer=new byte[81920];
        int n;
        while((n=src.Read(buffer))>0){
            if(dest.Length+n>files[0].Length)throw new InvalidDataException("Неверный размер файла ядра.");
            dest.Write(buffer,0,n);
        }
        if(dest.Length!=files[0].Length)throw new InvalidDataException("Неполный файл ядра.");
        dest.Position=0;
        return new(r.Version,Convert.ToHexString(SHA256.HashData(dest)));
    }
    internal static string[] Checks(Policy policy){
        var addresses=policy.Validate().Rules.Where(r=>r.Enabled && r.Type!="voice")
          .SelectMany(r=>(r.Type=="domain"?new[]{"1.1.1.1"}:Targets.Expand(r.Target,r.Type=="cidr"))
          .Select(ip=>new Destination(ip,r.Process,false)));
        return [Targets.Config([],false,50555),Targets.Config(addresses,policy.Rules.Any(r=>r.Enabled&&r.Type=="voice"),50555),
            Targets.Config([new Destination("1.1.1.1","Test.exe",false)],true,50555)];
    }
    internal static async Task<CoreRef> Stage(Release release,string dir,Policy policy){
        var data=await Download(release).ConfigureAwait(false);
        var candidate=Unpack(release,data,dir);
        string exe=Path.Combine(dir,"sing-box.exe");
        candidate.Verify(exe);
        using var version=Process.Start(new ProcessStartInfo(exe,"version"){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,WorkingDirectory=dir})!;
        var output=version.StandardOutput.ReadToEndAsync();
        if(!version.WaitForExit(10000)){version.Kill();throw new TimeoutException("Ядро не сообщило версию.");}
        if(version.ExitCode!=0 || (await output.ConfigureAwait(false)).Split('\n')[0].Trim()!="sing-box version "+release.Version)
            throw new InvalidDataException("Версия файла не совпадает с выпуском.");
        foreach(var config in Checks(policy)){
            using var check=Engine.Spawn("check",config,candidate:candidate,exe:exe);
        }
        return candidate;
    }
    internal static void InstallBase(string dir, Policy policy){
        var core=CoreRef.Bundled;
        using var http=Client(18);
        var release=Parse(http.GetStringAsync("https://api.github.com/repos/SagerNet/sing-box/releases/tags/v"+core.Version).GetAwaiter().GetResult());
        if(release.Version!=core.Version || !release.Digest.Equals("8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405",StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Сборка sing-box не соответствует выпуску.");
        if(Stage(release,dir,policy).GetAwaiter().GetResult()!=core)throw new InvalidDataException("Неверное ядро.");
    }
    internal static void Install(string expected,string? serviceDll=null){
        var before=CoreRef.Installed;
        before.Verify(before.InstalledPath);
        var release=Latest().GetAwaiter().GetResult();
        if(release.Version!=expected || Version.Parse(expected)<=Version.Parse(before.Version))
            throw new InvalidOperationException("Список версий изменился. Проверьте обновления ещё раз.");
        var tmp=Path.Combine(CoreRef.DirectoryPath,Guid.NewGuid().ToString("N")+".stage");
        Directory.CreateDirectory(tmp);
        try{
            var next=Stage(release,tmp,Host.Read()).GetAwaiter().GetResult();
            var folder=Path.GetDirectoryName(next.InstalledPath)!;
            if(!Directory.Exists(folder))Directory.Move(tmp,folder);
            next.Verify(next.InstalledPath);
            var active=CoreRef.Manifest;
            var staged=active+"."+Guid.NewGuid().ToString("N")+".new";
            try{
                File.WriteAllText(staged,JsonSerializer.Serialize(next));
                Host.ReplaceAndRestart(staged,active,next,serviceDll);
            }finally{File.Delete(staged);}
        }finally{
            if(Directory.Exists(tmp)){File.Delete(Path.Combine(tmp,"sing-box.exe"));Directory.Delete(tmp);}
        }
    }
    internal static int TestRelease(){
        string tmp=Path.Combine(AppContext.BaseDirectory,Guid.NewGuid().ToString("N")+".stage");
        string result=Path.Combine(AppContext.BaseDirectory,"release-check.log");
        Directory.CreateDirectory(tmp);
        try{
            var release=Latest().GetAwaiter().GetResult();
            var core=Stage(release,tmp,Host.Read()).GetAwaiter().GetResult();
            File.WriteAllText(result,$"PASS {core.Version} archive={release.Digest} exe={core.Hash}");return 0;
        }catch(Exception e){File.WriteAllText(result,e.Message);return 1;}
        finally{File.Delete(Path.Combine(tmp,"sing-box.exe"));Directory.Delete(tmp);}
    }
}
