using System.Diagnostics;
using System.ServiceProcess;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows;

namespace NAT64Manager;
internal sealed record Health(string Service,string Core,int Pid,string Status,int Routes);
internal static class Host
{
    internal const string Name="NAT64Manager";
    internal static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"NAT64 Manager");
    internal static string Config=>Path.Combine(Root,"rules.json");
    internal static string DiscordPath=>Path.Combine(Root,"discord.path");
    internal static string Journal=>Path.Combine(Root,"service.log");
    internal static string Draft=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),Name,"draft.json");
    internal static bool Installed=>File.Exists(Config) && File.Exists(Path.Combine(Root,Name+".exe"));
    internal static string Encode(Policy p)=>Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(p.Validate())));
    static Policy Decode(string value)=>JsonSerializer.Deserialize<Policy>(Convert.FromBase64String(value))!.Validate();
    internal static Policy Read()
    {
        var path=Installed?Config:Draft;
        return File.Exists(path)?JsonSerializer.Deserialize<Policy>(File.ReadAllText(path))!.Validate():Policy.Default;
    }
    internal static void Save(string file, Policy p)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        string tmp=file+"."+Guid.NewGuid().ToString("N");
        File.WriteAllText(tmp,JsonSerializer.Serialize(p.Validate(),new JsonSerializerOptions{WriteIndented=true}));
        File.Move(tmp,file,true);
    }
    internal static void Log(string message)
    {
        try{
            if(File.Exists(Journal) && new FileInfo(Journal).Length>256000)File.Move(Journal,Journal+".old",true);
            File.AppendAllText(Journal,$"{DateTime.Now:dd.MM HH:mm:ss}   {message.Replace('\n',' ').Replace('\r',' ')}\r\n");
        }catch(IOException){}
    }
    internal static string Status()
    {
        if(!Installed)return "Не установлена";
        try{using var svc=new ServiceController(Name);
            return svc.Status switch{ServiceControllerStatus.Running=>"Работает",ServiceControllerStatus.Stopped=>"Остановлена",_=>"Изменение состояния"};
        }catch{return "Недоступна";}
    }
    static void Sc(params string[] args)
    {
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"sc.exe")){UseShellExecute=false,CreateNoWindow=true};
        foreach(var arg in args)info.ArgumentList.Add(arg);
        using var p=Process.Start(info)!;
        if(!p.WaitForExit(15000) || p.ExitCode!=0)throw new Exception("Ошибка sc.exe при выполнении "+args[0]+". Проверьте службы Windows.");
    }
    static string InstalledDll=>Path.Combine(Root,Name+".dll");
    internal static Version? InstalledVersion {
        get{
            try{return Version.Parse(FileVersionInfo.GetVersionInfo(InstalledDll).FileVersion!);}
            catch{return null;}
        }
    }
    internal static Version Version=>typeof(Host).Assembly.GetName().Version!;
    internal static string VersionLabel=>Version.ToString(3);
    internal static bool CanUpgrade=>Installed && InstalledVersion is { } v && v>=new Version(0,1,0,0) && v<Version;
    internal static bool Compatible=>Installed && InstalledVersion==Version;
    internal static string HealthFile=>Path.Combine(Root,"runtime.json");
    internal static Health? Live(){
        try{
            using var f=new FileStream(HealthFile,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
            var h=JsonSerializer.Deserialize<Health>(f);
            if(h==null || File.GetLastWriteTimeUtc(f.SafeFileHandle)<DateTime.UtcNow.AddSeconds(-25))return null;
            return h;
        }catch(Exception){return null;}
    }
    internal static void Publish(Health h){
        string tmp=HealthFile+".tmp";
        File.WriteAllText(tmp,JsonSerializer.Serialize(h));
        File.Move(tmp,HealthFile,true);
    }
    static void StopService(ServiceController svc){
        svc.Refresh();
        if(svc.Status==ServiceControllerStatus.StartPending)svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(15));
        if(svc.Status!=ServiceControllerStatus.Stopped && svc.Status!=ServiceControllerStatus.StopPending)svc.Stop();
        svc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(32));
    }
    static void StartService(ServiceController svc, CoreRef core){
        File.Delete(HealthFile);
        svc.Start();svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(20));
        var elapsed=Stopwatch.StartNew();
        while(elapsed.Elapsed<TimeSpan.FromSeconds(35)){
            svc.Refresh();
            if(svc.Status==ServiceControllerStatus.Stopped)break;
            if(Live() is {} state && state.Service==VersionLabel && state.Core==core.Version &&
                (state.Status=="paused" || state.Status=="ready" && Engine.TunIndex()>0))return;
            Thread.Sleep(300);
        }
        throw new InvalidOperationException("Служба не подтвердила готовность. Откройте журнал.");
    }
    internal static void Transaction(bool running,Action stop,Action replace,Action start,Action reverse,Action resume){
        bool changed=false;
        try{
            if(running)stop();
            replace();changed=true;
            if(running)start();
        }catch(Exception error){
            try{
                if(changed){if(running)stop();reverse();}
                if(running)resume();
            }catch(Exception rollback){throw new Exception(error.Message+" Не удалось завершить восстановление. "+rollback.Message,error);}
            if(changed)throw new Exception(error.Message+" Возвращена предыдущая версия.",error);
            throw;
        }
    }
    internal static void ReplaceAndRestart(string staged,string target,CoreRef expected,string? serviceDll=null){
        using var svc=new ServiceController(Name);
        bool running=svc.Status==ServiceControllerStatus.Running;
        if(!running && svc.Status!=ServiceControllerStatus.Stopped)throw new Exception("Дождитесь завершения операции со службой.");
        var backup=target+"."+DateTime.UtcNow.Ticks+".bak";
        bool existed=File.Exists(target);
        var dllBackup=InstalledDll+"."+DateTime.UtcNow.Ticks+".bak";
        void UndoPrimary()=>Engine.WithSharingRetry(()=>{if(existed)File.Replace(backup,target,null);else File.Delete(target);return true;});
        Transaction(running,()=>StopService(svc),
            ()=>{
                Engine.WithSharingRetry(()=>{if(existed)File.Replace(staged,target,backup);else File.Move(staged,target);return true;});
                try{if(serviceDll!=null)Engine.WithSharingRetry(()=>{File.Replace(serviceDll,InstalledDll,dllBackup);return true;});}
                catch{UndoPrimary();throw;}
            },
            ()=>StartService(svc,expected),
            ()=>{
                if(serviceDll!=null)Engine.WithSharingRetry(()=>{File.Replace(dllBackup,InstalledDll,null);return true;});
                UndoPrimary();
            },
            ()=>{
                svc.Refresh();
                if(svc.Status==ServiceControllerStatus.StopPending)svc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(35));
                if(svc.Status==ServiceControllerStatus.Stopped)svc.Start();
                svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(25));
            });
        Log($"Обновление завершено • служба {VersionLabel} • sing-box {expected.Version} • "+(running?"перезапущена":"оставлена остановленной"));
    }
    static void UpdateService(string? next=null){
        if(!CanUpgrade)throw new InvalidOperationException("Не найдена более ранняя версия службы.");
        var core=CoreRef.Installed;
        core.Verify(core.InstalledPath);
        foreach(var config in CoreUpdate.Checks(Read())){
            using var check=Engine.Spawn("check",config,candidate:core,exe:core.InstalledPath);
        }
        var staged=Path.Combine(Root,Guid.NewGuid().ToString("N")+".new");
        try{
            File.Copy(typeof(Host).Assembly.Location,staged);
            if(next!=null)CoreUpdate.Install(next,staged);else ReplaceAndRestart(staged,InstalledDll,core);
        }finally{File.Delete(staged);}
    }
    static void Admin(string action,string value)
    {
        if(!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            throw new Exception("Требуются права администратора.");
        using var gate=new Mutex(false,@"Global\NAT64Manager.Update");
        try{if(!gate.WaitOne(0))throw new Exception("Выполняется другое действие со службой.");}catch(AbandonedMutexException){}
        if(action is "upgrade" or "both"){UpdateService(action=="both"?value:null);return;}
        if(action=="install"){
            var policy=Decode(value);
            if(Directory.Exists(Root))throw new Exception("Папка установки уже существует. Проверьте "+Root);
            var folder=Path.GetDirectoryName(CoreRef.Bundled.InstalledPath)!;
            Directory.CreateDirectory(folder);
            var copied=new List<string>();
            try{
                foreach(var name in AppUpdate.Files){
                    var target=Path.Combine(Root,name);
                    File.Copy(Path.Combine(AppContext.BaseDirectory,name),target,false);copied.Add(target);
                }
                copied.Add(CoreRef.Bundled.InstalledPath);
                CoreUpdate.InstallBase(folder,policy);
                copied.Add(CoreRef.Manifest);
                File.WriteAllText(CoreRef.Manifest,JsonSerializer.Serialize(CoreRef.Bundled));
                Save(Config,policy);copied.Add(Config);
                var log=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),@"discord\logs\discord-webrtc_0");
                File.WriteAllText(DiscordPath,log);copied.Add(DiscordPath);
                Sc("create",Name,"binPath=","\""+Path.Combine(Root,Name+".exe")+"\" --service","start=","delayed-auto","DisplayName=","NAT64 Manager");
            }catch{
                foreach(var path in copied)File.Delete(path);
                Directory.Delete(folder);Directory.Delete(Path.Combine(Root,"core"));Directory.Delete(Root);throw;
            }
            return;
        }
        if(!Installed)throw new Exception("Служба не установлена.");
        if(!Compatible)throw new Exception("Сначала обновите службу.");
        if(action=="save"){Save(Config,Decode(value));return;}
        if(action=="core"){CoreUpdate.Install(value);return;}
        using var svc=new ServiceController(Name);
        switch(action){
            case "auto-on":case "auto-off":
                Sc("config",Name,"start=",action=="auto-on"?"delayed-auto":"demand");
                return;
            case "stop":StopService(svc);return;
            case "start":case "restart":
                var core=CoreRef.Installed;
                core.Verify(core.InstalledPath);
                if(action=="restart")StopService(svc);
                StartService(svc,core);return;
            default:throw new Exception("Неизвестная команда.");
        }
    }
    internal static async Task Request(string action,Policy policy,string? version=null)
    {
        var payload=action is "install" or "save"?Encode(policy):action is "core" or "both"?version:"-";
        if(payload==null || (action is "core" or "both") && !CoreUpdate.ValidVersion(payload))throw new ArgumentException("Неверная версия ядра.");
        if(payload.Length>27000)throw new Exception("Профиль слишком большой для передачи. Сократите список.");
        var psi=new ProcessStartInfo(Installed && action is not ("upgrade" or "both")?Path.Combine(Root,Name+".exe"):Environment.ProcessPath!){
            Verb="runas",UseShellExecute=true,Arguments=$"--admin {action} {payload}"};
        using var proc=Process.Start(psi)!;await proc.WaitForExitAsync();
        if(proc.ExitCode!=0)throw new Exception("Действие не завершено.");
    }
    [STAThread]
    public static int Main(string[] args)
    {
        if(args is ["--replace-ui",var id])return AppUpdate.Complete(id);
        if(args is ["--service"]){
            if(!Path.GetFullPath(AppContext.BaseDirectory).TrimEnd('\\').Equals(Root,StringComparison.OrdinalIgnoreCase))return 2;
            ServiceBase.Run(new ManagerService());return 0;
        }
        if(args is ["--self-test"])return Tests.Run();
        if(args is ["--check-manager-release"])return AppUpdate.TestRelease();
        if(args is ["--check-release"])return CoreUpdate.TestRelease();
        try{
            if(args is ["--admin",var action,var data]){Admin(action,data);return 0;}
            var app=new Application();
            var view=new MainWindow();
            if(args is ["--ui-check"])return 0;
            if(args is ["--preview"]){view.Preview();return 0;}
            if(args is ["--updates"] or ["--continue-update"]){view.ContinueUpdates=args[0]=="--continue-update";view.OpenUpdates();}
            return app.Run(view);
        }catch(Exception e){
            if(args is ["--ui-check"])return 1;
            if(args is ["--preview"]){File.WriteAllText(Path.Combine(AppContext.BaseDirectory,"preview-error.log"),e.ToString());return 1;}
            MessageBox.Show(e.Message,"NAT64 Manager",MessageBoxButton.OK,MessageBoxImage.Warning);return 1;
        }
    }
}
