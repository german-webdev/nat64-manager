using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;

namespace NAT64Manager;
public partial class MainWindow
{
    string mode="system";
    bool dark;
    Button? selectedPage;
    int kind;
    static readonly string SettingsPath=Path.Combine(Path.GetDirectoryName(Host.Draft)!,"theme.txt");
    static readonly (string Name,string Light,string Dark)[] Palette=[
        ("Canvas","#F3F6F9","#10151C"), ("Surface","#FFFFFF","#1B232D"),
        ("Sidebar","#FFFFFF","#151C25"), ("Ink","#182D40","#ECF1F6"),
        ("Muted","#536A7C","#A9BBCC"), ("Line","#DCE5EC","#303E4C"),
        ("FieldLine","#BACBD7","#4B5E70"), ("Field","#FAFCFE","#111922"),
        ("NavText","#4C6276","#BCD0DE"), ("ButtonBg","#EBF0F5","#2C3948"),
        ("ActionBg","#086F61","#67DFC3"), ("OnAction","#FFFFFF","#092C27"),
        ("AccentText","#006557","#7FE6CD"), ("AccentBg","#DBF2EB","#143F3B"),
        ("Header","#E9EFF4","#232F3D"), ("Danger","#A82C35","#FF949B"),
        ("Toggle","#098273","#178474"), ("Off","#8192A2","#5A6D7F")];
    Brush Tone(string key)=>(Brush)Resources[key];
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h,int id,ref int value,int size);
    void UpdateCaption()
    {
        var handle=new WindowInteropHelper(this).Handle;
        int value=dark?1:0;
        if(handle!=IntPtr.Zero)DwmSetWindowAttribute(handle,20,ref value,4);
    }
    static bool IsDarkOS()
    {
        try{return Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize","AppsUseLightTheme",1) is 0;}
        catch{return false;}
    }
    void InitializeAppearance(){
        try{
            if(File.Exists(SettingsPath))mode=File.ReadAllText(SettingsPath).Trim() switch{"dark"=>"dark","light"=>"light",_=>"system"};
        }catch(IOException){}
        SourceInitialized+=(_,_)=>UpdateCaption();
        ApplyAppearance();
    }
    void ApplyAppearance()
    {
        dark=mode=="dark" || mode=="system" && IsDarkOS();
        foreach(var c in Palette) Resources[c.Name]=Paint(dark?c.Dark:c.Light);
        var buttons=new[]{SystemTheme,LightTheme,DarkTheme};
        var checks=new[]{Check0,Check1,Check2};
        for(int i=0;i<3;i++){
            bool active=mode==(string)buttons[i].Tag;
            buttons[i].Background=active?Tone("ButtonBg"):Brushes.Transparent;
            buttons[i].Foreground=active?Tone("Ink"):Tone("NavText");
            checks[i].Visibility=active?Visibility.Visible:Visibility.Hidden;
        }
        UpdateCaption();Navigate(selectedPage??RulesNav,null!);DrawRules();MarkKind();Refresh();
    }
    void SelectTheme(object sender,RoutedEventArgs args)
    {
        mode=(string)((Button)sender).Tag;
        ApplyAppearance();
        try{
            Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
            File.WriteAllText(SettingsPath,mode);
        }catch(Exception e){MessageBox.Show("Не удалось сохранить тему. "+e.Message,"NAT64 Manager");}
    }
    void MarkKind(){
        var choices=new[]{Type0,Type1,Type2,Type3};
        for(int i=0;i<4;i++){
            choices[i].Background=Tone(kind==i?"AccentBg":"ButtonBg");
            choices[i].Foreground=Tone(kind==i?"AccentText":"Ink");
        }
    }
    void ServiceInfo()
    {
        var (label,info)=Startup();
        bool on=label=="Включён";
        AutoState.Text=label;StartupInfo.Text=info;
        AutoState.Foreground=Tone(on?"AccentText":"Muted");
        AutoToggle.Background=Tone(on?"Toggle":"Off");
        AutoToggle.HorizontalContentAlignment=on?HorizontalAlignment.Right:HorizontalAlignment.Left;
        AutoToggle.IsEnabled=!busy && Host.Compatible && label is "Включён" or "Выключен";
        AutoToggle.ToolTip=on?"Выключить автозапуск":"Включить автозапуск";
        var version=Host.InstalledVersion;
        bool upgrade=Host.CanUpgrade;
        AboutVersion.Text="NAT64 Manager   ·   "+Host.VersionLabel;
        ServiceVersion.Text=version==null?"Служба Windows":"Служба Windows   "+version.ToString(3);
        UpgradeInfo.Text=upgrade?"Доступна версия "+Host.VersionLabel:
            version>Host.Version?"Установлена более новая служба. Обновите менеджер.":"NAT64 Manager   "+Host.VersionLabel;
        RestartButton.IsEnabled=!busy && Host.Compatible && Host.Status()=="Работает";
        try{
            var core=CoreRef.Current;
            CoreVersion.Text=(Host.Installed?"Установлено  ":"При установке  ")+core.Version;
            VerifyButton.IsEnabled=Host.Installed && !busy;
        }catch(Exception){CoreVersion.Text="Не удалось прочитать версию"; VerifyButton.IsEnabled=false;}
    }
    static (string,string) Startup()
    {
        if(!Host.Installed)return ("Не настроен","Автозапуск доступен после установки службы.");
        try{
            using var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Host.Name);
            return k?.GetValue("Start") switch{
                2 when k.GetValue("DelayedAutoStart") is 1 => ("Включён","Служба запускается с задержкой после загрузки Windows."),
                2 => ("Включён","Служба запускается при загрузке Windows."),
                3 => ("Выключен","После перезагрузки службу можно запустить вручную."),
                4 => ("Отключён","Служба отключена в настройках Windows."),
                _ => ("Нет данных","Проверьте параметры службы в Windows.")};
        }catch{return ("Нет данных","Нет доступа к параметрам службы.");}
    }
    async void ToggleAuto(object sender,RoutedEventArgs e){
        if(!AutoToggle.IsEnabled)return;
        await Execute(Startup().Item1=="Включён"?"auto-off":"auto-on");
    }
    async void Restart(object sender,RoutedEventArgs e){
        if(Confirm("Перезапустить службу? Активные соединения через NAT64 могут прерваться."))await Execute("restart");
    }
}
