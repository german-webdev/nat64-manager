using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using System.Text.Json;

namespace NAT64Manager;
public partial class MainWindow:Window
{
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(2)};
    List<Rule> rules=[..Host.Read().Rules];
    static readonly string[] types=["domain","ip","cidr","voice"];
    int editing;
    bool dirty,busy;
    static Brush Paint(string hex)=>(Brush)new BrushConverter().ConvertFromString(hex)!;
    public MainWindow()
    {
        InitializeComponent();
        InitializeAppearance();

        timer.Tick+=(_,_)=>{if(!checking && !busy && DateTime.UtcNow>=nextCheck)_=CheckAll();if(mode=="system" && dark!=IsDarkOS())ApplyAppearance();else Refresh();};
        Loaded+=async(_,_)=>{timer.Start();if(ContinueUpdates)await RunUpdate(true);else await CheckAll();};
        Closing+=(_,e)=>{if(busy || updating || dirty && !Confirm("Закрыть без сохранения изменений?"))e.Cancel=true;};
        PreviewKeyDown+=(_,e)=>{if(e.Key==Key.Escape){Cancel(this,null!);}};
    }
    static bool Confirm(string message)=>MessageBox.Show(message,"NAT64 Manager",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;
    void Navigate(object sender,RoutedEventArgs e)
    {
        selectedPage=(Button)sender;
        ServiceCard.Visibility=sender==RulesNav || sender==SystemNav?Visibility.Visible:Visibility.Collapsed;
        Changes.Visibility=sender==RulesNav && dirty?Visibility.Visible:Visibility.Collapsed;
        var nav=new[]{RulesNav,SystemNav,LogNav,HelpNav,UpdateNav};
        var pages=new FrameworkElement[]{RulesPage,SystemPage,LogPage,HelpPage,UpdatesPage};
        for(int i=0;i<nav.Length;i++){
            bool active=nav[i]==sender;
            nav[i].Background=active?Tone("AccentBg"):Brushes.Transparent;
            nav[i].Foreground=Tone(active?"AccentText":"NavText");
            pages[i].Visibility=active?Visibility.Visible:Visibility.Collapsed;
            if(active)TitleText.Text=new[]{"Правила маршрутизации","Служба и ядро","Журнал","Справка","Обновления"}[i];
        }
        if(sender==LogNav || sender==UpdateNav)Refresh();
    }
    Release? latest;
    bool checking;
    static string RuntimeSummary(){
        if(!Host.Compatible)return Host.CanUpgrade?"Доступна новая версия службы":"Служба другой версии";
        var h=Host.Live();
        if(h==null || h.Service!=Host.VersionLabel)return "Нет свежих данных от службы";
        return h.Status switch {
            "paused"=>"Маршрутизация приостановлена",
            "error"=>"Ошибка маршрутизации. Подробности в журнале.",
            "ready"=>h.Routes>0?$"Туннель готов   ·   Маршрутов IPv4 — {h.Routes}":"Туннель готов",
            _=>"Изменение состояния туннеля"
        };
    }
    void Refresh()
    {
        var s=Host.Status();
        bool installed=Host.Installed,running=s=="Работает";
        string[] lines=[];
        try{if(selectedPage==LogNav && File.Exists(Host.Journal)){using var stream=new FileStream(Host.Journal,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);using var reader=new StreamReader(stream);lines=reader.ReadToEnd().Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries).TakeLast(100).Reverse().ToArray();}}catch(IOException){}
        History.Text=lines.Length>0?string.Join(Environment.NewLine,lines):"После первого запуска здесь появятся события.";
        StatusText.Text=s=="Изменение состояния"?"Изменение состояния службы":"Служба "+s.ToLowerInvariant();
        ServiceInfo();UpdateInfo();
        DetailText.Text=!installed?"Доступна настройка локального профиля":running?RuntimeSummary():
            s=="Остановлена"?"Маршрутизация выключена":"Проверьте состояние службы в Windows.";
        Power.Foreground=Tone(running?"AccentText":"Muted");
        Badge.Background=Tone(running?"AccentBg":"ButtonBg");
        Changes.Visibility=selectedPage==RulesNav && dirty?Visibility.Visible:Visibility.Collapsed;
        ServiceAction.Content=!installed?"Установить службу":running?"Остановить":"Запустить";
        ServiceAction.IsEnabled=!busy && (!installed || Host.Compatible && (running || !dirty && s=="Остановлена"));
        RulesPage.IsEnabled=!installed || Host.Compatible;
        SaveButton.IsEnabled=!busy && dirty && (!installed || Host.Compatible);
        SaveButton.Content=installed?"Применить":"Сохранить профиль";
        Notice.Text="Есть несохранённые изменения.";
    }
    void Change(){dirty=true;DrawRules();Refresh();}
    void DrawRules()
    {
        Rows.Children.Clear();
        Count.Text=$"Включено {rules.Count(r=>r.Enabled)} из {rules.Count}";
        if(rules.Count==0)Rows.Children.Add(new TextBlock{Text="Добавьте правило для приложения или адреса.",Margin=new Thickness(22),Foreground=Tone("Muted")});
        for(int k=0;k<rules.Count;k++){
            int i=k;var r=rules[i];
            var g=new Grid{Margin=new Thickness(20,15,20,15)};
            foreach(var width in new[]{new GridLength(1.4,GridUnitType.Star),new GridLength(1,GridUnitType.Star),new GridLength(139)})
                g.ColumnDefinitions.Add(new ColumnDefinition{Width=width});
            var label=new StackPanel{Margin=new Thickness(0,0,10,0)};
            label.Children.Add(new TextBlock{Text=r.Target,FontWeight=FontWeights.SemiBold,TextTrimming=TextTrimming.CharacterEllipsis,ToolTip=r.Target});
            label.Children.Add(new TextBlock{Text=r.Caption,Foreground=Tone("Muted"),FontSize=12,Margin=new Thickness(0,4,0,0)});
            g.Children.Add(label);
            var app=new TextBlock{Text=r.Scope,ToolTip=r.Scope,TextTrimming=TextTrimming.CharacterEllipsis,Margin=new Thickness(0,0,10,0),VerticalAlignment=VerticalAlignment.Center};
            Grid.SetColumn(app,1);g.Children.Add(app);
            var buttons=new StackPanel{Orientation=Orientation.Horizontal,VerticalAlignment=VerticalAlignment.Center};
            Grid.SetColumn(buttons,2);g.Children.Add(buttons);
            var toggle=new Button{Padding=new Thickness(0),Width=44,Height=24,ToolTip=r.Enabled?"Выключить":"Включить",
                Background=Tone(r.Enabled?"Toggle":"Off"),HorizontalContentAlignment=r.Enabled?HorizontalAlignment.Right:HorizontalAlignment.Left,
                Content=new System.Windows.Shapes.Ellipse{Width=16,Height=16,Fill=Brushes.White,Margin=new Thickness(4)}};
            toggle.Click+=(_,_)=>{rules[i]=r with{Enabled=!r.Enabled};Change();};buttons.Children.Add(toggle);
            foreach(var item in new[]{("\uE70F","Изменить"),("\uE74D","Удалить")}){
                var b=new Button{Content=item.Item1,FontFamily=new FontFamily("Segoe Fluent Icons"),Foreground=Tone("Muted"),
                    ToolTip=item.Item2,Background=Tone("ButtonBg"),Padding=new Thickness(9),Margin=new Thickness(12,0,0,0)};
                b.Click+=(_,_)=>{if(item.Item2=="Изменить")Edit(i);else if(Confirm($"Удалить правило «{r.Target}»?")){rules.RemoveAt(i);Change();}};
                buttons.Children.Add(b);
            }
            Rows.Children.Add(new Border{Child=g,BorderBrush=Tone("Line"),BorderThickness=new Thickness(0,0,0,k+1==rules.Count?0:1)});
        }
    }
    void Add(object sender,RoutedEventArgs e)=>Edit(-1);
    void Edit(int i){
        editing=i;
        var r=i<0?new Rule("domain",""):rules[i];
        EditTitle.Text=i<0?"Новое правило":"Изменить правило";
        SetKind(Array.IndexOf(types,r.Type));
        Target.Text=r.Type=="voice"?"":r.Target;ProcessName.Text=r.Process;
        EditError.Text="";Overlay.Visibility=Visibility.Visible;Target.Focus();
    }
    void SelectKind(object sender,RoutedEventArgs e)=>SetKind(int.Parse((string)((Button)sender).Tag));
    void SetKind(int i){
        kind=i;MarkKind();
        Fields.Visibility=i==3?Visibility.Collapsed:Visibility.Visible;
        FieldTitle.Text=new[]{"Домен, например github.com","Адрес, например 1.1.1.1","Подсеть, например 1.1.1.0/28",""}[i];
        EditHint.Text=new[]{"Обновление адресов раз в минуту. Правило распространяется на сайты с общим IP.","Протоколы TCP и UDP.","Допускаются публичные подсети /24–/32. Лимит профиля — 256 адресов.","Голосовой сервер определяется автоматически при входе в канал. Правило применяется к UDP-трафику Discord на выбранный сервер."}[i];
    }
    void Apply(object sender,RoutedEventArgs e){
        try{
            var next=rules.ToList();
            var r=new Rule(types[kind],Target.Text,ProcessName.Text,editing<0 || rules[editing].Enabled);
            if(editing<0)next.Add(r);else next[editing]=r;
            rules=[..new Policy([..next]).Validate().Rules];Cancel(sender,e);Change();
        }catch(Exception ex){EditError.Text=ex.Message;}
    }
    void PickApp(object sender,RoutedEventArgs e){
        var file=new Microsoft.Win32.OpenFileDialog{Title="Выберите программу",Filter="Программы (*.exe)|*.exe",CheckFileExists=true};
        if(file.ShowDialog(this)==true)ProcessName.Text=Path.GetFileName(file.FileName);
    }
    void Cancel(object sender,RoutedEventArgs e)=>Overlay.Visibility=Visibility.Collapsed;
    async Task Execute(string action)
    {
        if(busy)return;
        busy=true;IsEnabled=false;
        OperationInfo.Text=action is "both" or "core"?"Загрузка и проверка сборки sing-box…":"Применение изменений…";
        try{
            var policy=new Policy([..rules]).Validate();
            if(action=="save" && !Host.Installed)Host.Save(Host.Draft,policy);
            else await Host.Request(action,policy,latest?.Version);
            if(action is "install" or "save")dirty=false;
            if(action is "core" or "both"){
                if(CoreRef.Installed.Version!=latest?.Version)throw new Exception("Смена версии не подтверждена.");
                CoreInfo.Text="Ядро обновлено и проверено.";
            }
            if((action is "upgrade" or "both") && !Host.Compatible)throw new Exception("Смена версии службы не подтверждена.");
            OperationInfo.Text=action switch{
                "restart"=>"Служба перезапущена.",
                "upgrade" or "core" or "both"=>Host.Status()=="Работает"?"Обновление завершено. Служба перезапущена.":"Обновление завершено. Служба остановлена.",
                "auto-on" or "auto-off"=>"Настройка автозапуска сохранена.",
                _=>""
            };
        }catch(Exception ex){OperationInfo.Text="Действие не завершено.";if(ex is not System.ComponentModel.Win32Exception {NativeErrorCode:1223})MessageBox.Show(ex.Message,"NAT64 Manager");}
        finally{IsEnabled=true;busy=false;Refresh();}
    }
    async void SaveRules(object sender,RoutedEventArgs e)=>await Execute("save");
    async void Manage(object sender,RoutedEventArgs e){
        if(!Host.Installed){
            if(Confirm("Установить службу и текущий профиль в Program Files? Потребуются права администратора. Будет загружен sing-box с GitHub. Автозапуск с Windows будет включён. Для немедленного запуска нажмите «Запустить»."))await Execute("install");
        }else if(Host.Status()=="Работает")await Execute("stop");
        else if(Confirm("Запустить службу и включить выборочные маршруты?"))await Execute("start");
    }
    void VerifyCore(object sender,RoutedEventArgs e){
        try{
            var current=CoreRef.Current;
            current.Verify(Host.Installed?current.InstalledPath:Engine.Core);
            CoreInfo.Text="SHA-256 совпадает с проверенной сборкой "+current.Version+".";
        }catch(Exception ex){CoreInfo.Text=ex.Message;}
    }
    internal void Preview()
    {
        var current=rules.ToList();
        rules=[Rule.Voice];Edit(-1);Target.Text="github.com"; ProcessName.Text="Test.exe";Apply(this,null!);
        if(rules.Count!=2 || Overlay.Visibility==Visibility.Visible || !dirty || (Host.Compatible && !SaveButton.IsEnabled))throw new Exception("Editor failed");
        Edit(1);Target.Text="http://bad/";Apply(this,null!);
        if(EditError.Text.Length==0 || rules[1].Target!="github.com")throw new Exception("Invalid rule accepted");
        Cancel(this,null!);rules=current;dirty=false;
        Navigate(SystemNav,null!);VerifyCore(this,null!);
        if(!CoreInfo.Text.Contains("SHA-256"))throw new Exception("UI core check failed");
        Navigate(LogNav,null!);Navigate(RulesNav,null!);
        mode="system";ApplyAppearance();Render("preview");
        foreach(var theme in new[]{"light","dark"}){
            mode=theme;ApplyAppearance();
            Navigate(RulesNav,null!);Render(theme);
            Navigate(SystemNav,null!);Render(theme+"-service");
            Navigate(UpdateNav,null!);Render(theme+"-updates");
            Navigate(HelpNav,null!);Render(theme+"-help");
            Navigate(RulesNav,null!);Edit(-1);Render(theme+"-edit");Cancel(this,null!);
        }
    }
    void Render(string name)
    {
        var root=(FrameworkElement)Content;
        root.Measure(new Size(1030,640));root.Arrange(new Rect(0,0,1030,640));root.UpdateLayout();
        var bitmap=new RenderTargetBitmap(1030,640,96,96,PixelFormats.Pbgra32);
        bitmap.Render(root);
        var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream=File.Create(Path.Combine(AppContext.BaseDirectory,name+".png"));encoder.Save(stream);
    }
}
