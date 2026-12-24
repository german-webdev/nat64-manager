using System.Windows;
namespace NAT64Manager;
public partial class MainWindow
{
    DateTime nextCheck=DateTime.MaxValue;
    Release? manager;
    string managerProblem="",coreProblem="";
    bool newerApp=>manager!=null && Version.Parse(manager.Version)>Version.Parse(Host.VersionLabel);
    bool newerCore=>latest!=null && Version.Parse(latest.Version)>Version.Parse(CoreRef.Current.Version);
    internal void OpenUpdates()=>Navigate(UpdateNav,null!);
    void ShowUpdates(object sender,RoutedEventArgs e)=>OpenUpdates();
    static async Task<(Release? release,string error)> Query(bool app){
        try{return(await CoreUpdate.Latest(app),"");}
        catch(HttpRequestException e){return(null,e.StatusCode is {} c?$"GitHub вернул HTTP {(int)c}":"Нет связи с GitHub");}
        catch(TaskCanceledException){return(null,"Истекло время ожидания GitHub");}
        catch(Exception){return(null,"Не удалось проверить пакет релиза");}
    }
    Task? pending;
    bool updating;
    Task CheckAll()=>pending is {IsCompleted:false}?pending:pending=QueryAll();
    async Task QueryAll(){
        if(checking || busy)return;
        checking=true;
        CheckTime.Text="Проверяем GitHub Releases…";
        manager=latest=null;
        Refresh();
        try{
            var results=await Task.WhenAll(Query(true),Query(false));
            (manager,managerProblem)=results[0];
            (latest,coreProblem)=results[1];
            CheckTime.Text=$"Проверено в {DateTime.Now:HH:mm}"+(manager==null||latest==null?"  ·  Есть ошибки":"");
            CoreInfo.Text=coreProblem!=""?coreProblem:newerCore?"Доступна версия "+latest!.Version+".":"Установлена актуальная версия.";
        }catch(Exception e){CheckTime.Text="Ошибка проверки";OperationInfo.Text=e.Message;}
        finally{
            nextCheck=DateTime.UtcNow.AddHours(6);
            checking=false;Refresh();
        }
    }

    void UpdateInfo(){
        string Show(string local,Release? release,string problem)=>local+"    ·    "+(checking?"Идёт проверка":problem!=""?problem:
            release==null?"Проверка не выполнялась":Version.Parse(release.Version)>Version.Parse(local)?"Доступна "+release.Version:"Актуальная версия");
        ManagerUpdateDetail.Text=Show(Host.VersionLabel,manager,managerProblem);
        var installed=Host.InstalledVersion;
        string target=newerApp?manager!.Version:Host.VersionLabel;
        ServiceUpdateDetail.Text=installed==null?"Не установлена":installed.ToString(3)+"    ·    "+
            (installed<Version.Parse(target+".0")?"Доступна "+target+(newerApp?" с новой версией менеджера":""):
            installed>Host.Version?"Обновите менеджер":"Актуальная версия");
        bool core=false;
        try{
            core=newerCore;
            CoreUpdateDetail.Text=Host.Installed?Show(CoreRef.Current.Version,latest,coreProblem):
                "Поставляется при установке службы   ·   "+CoreRef.Bundled.Version;
        }catch{CoreUpdateDetail.Text="Не удалось прочитать версию ядра";}
        CheckButton.IsEnabled=!updating && !busy && !dirty;
        var names=new List<string>();
        if(newerApp)names.Add("Менеджер");
        if(Host.CanUpgrade || installed!=null && installed<Version.Parse(target+".0"))names.Add("Служба");
        if(Host.Installed && core)names.Add("sing-box");
        ToastList.Text=string.Join(" · ",names);
        UpdateDot.Visibility=names.Count>0?Visibility.Visible:Visibility.Collapsed;
        UpdateToast.Visibility=selectedPage!=UpdateNav && names.Count>0?Visibility.Visible:Visibility.Collapsed;
        if(dirty)OperationInfo.Text="Сначала сохраните изменения правил.";
        else if(OperationInfo.Text=="Сначала сохраните изменения правил.")OperationInfo.Text="";
    }
    internal bool ContinueUpdates;
    async void CheckAndUpdate(object sender,RoutedEventArgs e)=>await RunUpdate(false);

    internal static string Plan(bool manager,bool upgrade,bool compatible,bool core) =>
        manager?"manager":upgrade?(core?"both":"upgrade"):compatible && core?"core":"none";

    async Task RunUpdate(bool resumed){
        if(updating || busy || dirty)return;
        updating=true;IsEnabled=false;
        CheckButton.Content="Проверяем…";
        OperationInfo.Text="Проверка версий менеджера, службы и sing-box…";
        try{
            await CheckAll();
            if(manager==null || Host.Installed && latest==null){
                OperationInfo.Text="Не удалось проверить все версии. Повторите попытку позже.";
                return;
            }
            CheckButton.Content="Обновляем…";
            var step=Plan(newerApp,Host.CanUpgrade,Host.Compatible,Host.Installed && newerCore);
            if(step=="manager"){
                if(resumed)throw new InvalidOperationException("Во время установки сменился выпуск менеджера. Повторите проверку.");
                OperationInfo.Text="Загрузка и проверка менеджера "+manager.Version+"…";
                await AppUpdate.Prepare(manager);
                updating=false;timer.Stop();Close();return;
            }
            if(step=="none"){
                OperationInfo.Text=Host.Installed && !Host.Compatible?"Проверьте версию установленной службы.":
                    resumed?"Менеджер обновлён. Все компоненты актуальны.":"Все установленные компоненты актуальны.";
                return;
            }
            await Execute(step);
        }catch(Exception ex){OperationInfo.Text="Обновление не завершено. "+ex.Message;}
        finally{
            updating=false;IsEnabled=true;
            CheckButton.Content="Проверить и обновить";Refresh();
        }
    }
}
