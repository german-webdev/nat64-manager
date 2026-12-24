using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;

namespace NAT64Manager;

internal static class AppUpdate
{
    internal static readonly string[] Files=["NAT64Manager.exe","NAT64Manager.dll","NAT64Manager.deps.json",
        "NAT64Manager.runtimeconfig.json","System.ServiceProcess.ServiceController.dll"];
    const string StagePrefix=".nat64-update-";
    internal static void Unpack(Release release,byte[] data,string stage){
        if(data.LongLength!=release.Size || !Convert.ToHexString(SHA256.HashData(data)).Equals(release.Digest,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Сумма SHA-256 или размер архива менеджера не совпали с GitHub.");
        using var zip=new ZipArchive(new MemoryStream(data),ZipArchiveMode.Read);
        if(zip.Entries.Count!=Files.Length)throw new InvalidDataException("Изменён состав пакета. Нужна ручная проверка.");
        foreach(string name in Files){
            var matching=zip.Entries.Where(x=>x.FullName==name).ToArray();
            if(matching.Length!=1 || matching[0].Length is <=0 or >16777216)throw new InvalidDataException("Некорректный файл "+name);
            matching[0].ExtractToFile(Path.Combine(stage,name),false);
        }
        var actual=AssemblyName.GetAssemblyName(Path.Combine(stage,Files[1]));
        if(actual.Name!=Host.Name || actual.Version?.ToString(3)!=release.Version)
            throw new InvalidDataException("Версия программы не соответствует тегу.");
    }
    static bool Elevated=>new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    internal static async Task ValidatePackage(Release release,string stage){
        var data=await CoreUpdate.Download(release).ConfigureAwait(false);
        Unpack(release,data,stage);
        using var check=Process.Start(new ProcessStartInfo(Path.Combine(stage,Files[0]),"--ui-check"){
            UseShellExecute=false,WorkingDirectory=stage})!;
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(25));
        await check.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        if(check.ExitCode!=0)throw new InvalidOperationException("Не прошла проверка интерфейса новой версии.");
    }
    internal static int TestRelease(){
        string stage=Directory.CreateTempSubdirectory("ManagerPackage-").FullName;
        string log=Path.Combine(AppContext.BaseDirectory,"manager-check.log");
        try{
            var release=CoreUpdate.Latest(true).GetAwaiter().GetResult();
            ValidatePackage(release,stage).GetAwaiter().GetResult();
            File.WriteAllText(log,$"PASS {release.Version} archive={release.Digest}");return 0;
        }catch(Exception e){File.WriteAllText(log,e.Message);return 1;}
        finally{
            foreach(var name in Files)File.Delete(Path.Combine(stage,name));
            try{Directory.Delete(stage);}catch(IOException){}
        }
    }
    internal static async Task Prepare(Release release){
        if(Elevated || Engine.InServiceFolder)
            throw new InvalidOperationException("Для обновления откройте переносимую копию менеджера без прав администратора.");
        if(Version.Parse(release.Version)<=Version.Parse(Host.VersionLabel))throw new InvalidOperationException("Обновление уже установлено.");
        var stage=Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory,StagePrefix+Guid.NewGuid().ToString("N"))).FullName;
        try{
            await ValidatePackage(release,stage);
            string exe=Path.Combine(stage,Files[0]);
            Process.Start(new ProcessStartInfo(exe,"--replace-ui "+Environment.ProcessId){UseShellExecute=false,WorkingDirectory=stage})!.Dispose();
        }catch{
            foreach(var name in Files)try{File.Delete(Path.Combine(stage,name));}catch(IOException){}
            throw;
        }
    }
    internal static void Swap(string stage,string target,string backup,Action launch){
        Directory.CreateDirectory(backup);
        var changed=new Stack<string>();
        try{
            foreach(string name in Files){
                string copy=Path.Combine(backup,name+".new");
                File.Copy(Path.Combine(stage,name),copy);
                Engine.WithSharingRetry(()=>{File.Replace(copy,Path.Combine(target,name),Path.Combine(backup,name));return true;});
                changed.Push(name);
            }
            launch();
        }catch{
            foreach(var name in changed)
                Engine.WithSharingRetry(()=>{File.Replace(Path.Combine(backup,name),Path.Combine(target,name),null);return true;});
            throw;
        }
    }
    internal static int Complete(string parentId){
        var dir=new DirectoryInfo(AppContext.BaseDirectory);
        if(Elevated || dir.Parent==null || !dir.Name.StartsWith(StagePrefix,StringComparison.Ordinal) ||
            !Guid.TryParseExact(dir.Name[StagePrefix.Length..],"N",out _) || !int.TryParse(parentId,out int id))return 2;
        string target=dir.Parent.FullName;
        if(target.Equals(Host.Root,StringComparison.OrdinalIgnoreCase))return 2;
        var exe=Path.Combine(target,Files[0]);
        try{
            try{
                using var owner=Process.GetProcessById(id);
                if(!owner.HasExited && (!string.Equals(owner.MainModule?.FileName,exe,StringComparison.OrdinalIgnoreCase) || !owner.WaitForExit(30000)))
                    throw new Exception("Закройте прежнее окно и повторите обновление.");
            }catch(ArgumentException){} // the previous window already exited
            var backup=Path.Combine(target,".nat64-previous-"+Guid.NewGuid().ToString("N"));
            Swap(dir.FullName,target,backup,()=>{
                using var app=Process.Start(new ProcessStartInfo(exe,"--continue-update"){UseShellExecute=false,WorkingDirectory=target})!;
            });
            return 0;
        }catch(Exception e){
            MessageBox.Show("Не удалось заменить файлы менеджера. "+e.Message,Host.Name,MessageBoxButton.OK,MessageBoxImage.Warning);
            return 1;
        }
    }
}
