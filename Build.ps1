[CmdletBinding()]
param([string]$Version, [switch]$Package)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$projectVersion=([xml](Get-Content .\NAT64Manager.csproj -Raw)).Project.PropertyGroup.Version
if(!$Version){$Version=$projectVersion}
if($Version -notmatch '^\d+\.\d+\.\d+$' -or ($Package -and $Version -ne $projectVersion)){throw 'Invalid release version'}
$sha='221A7ECB4E3CAA723F77976ED4E085D625F54D776D1425492AEEF4A90CB814D6'
$archive='8CCCFC8E6C8F1FE5C52095F62140B86C0B507A94B94010DB4281B7DEC7C27405'
if(!(Test-Path .\core\sing-box.exe) -or (Get-FileHash .\core\sing-box.exe).Hash -ne $sha){
    $temp=New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))
    try{
        $zip=Join-Path $temp.FullName 'upstream.zip'
        Invoke-WebRequest 'https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-windows-amd64.zip' -OutFile $zip -TimeoutSec 120
        if((Get-FileHash $zip).Hash -ne $archive){throw 'Archive checksum failed'}
        $folder=Join-Path $temp.FullName 'release'
        Expand-Archive -LiteralPath $zip -DestinationPath $folder
        $exe=Join-Path $folder 'sing-box-1.14.11-windows-amd64\sing-box.exe'
        if((Get-FileHash $exe).Hash -ne $sha){throw 'Executable checksum failed'}
        New-Item -ItemType Directory -Force -Path .\core | Out-Null
        Copy-Item -LiteralPath $exe -Destination .\core\sing-box.exe -Force
    }finally{
        if($temp.Parent.FullName.TrimEnd('\') -eq [IO.Path]::GetTempPath().TrimEnd('\') -and $temp.Name -match '^[0-9a-f]{32}$'){
            Remove-Item -LiteralPath $temp.FullName -Recurse -Force
        }
    }
}
dotnet publish .\NAT64Manager.csproj -c Release -o out --nologo --disable-build-servers -p:UseSharedCompilation=false "-p:Version=$Version"
if($LASTEXITCODE){throw 'Build failed'}
foreach($arg in @('--self-test','--preview')){
    $p=Start-Process -FilePath "$PSScriptRoot\out\NAT64Manager.exe" -ArgumentList $arg -WindowStyle Hidden -PassThru
    if(!$p.WaitForExit(90000)){throw "Timeout $arg"}
    if($p.ExitCode){
        if(Test-Path .\out\test-results.log){Get-Content .\out\test-results.log -Tail 10}
        if(Test-Path .\out\preview-error.log){Get-Content .\out\preview-error.log}
        throw "Failed $arg"
    }
}
Get-Content .\out\test-results.log -Tail 2
if($Package){
    $files=@('NAT64Manager.exe','NAT64Manager.dll','NAT64Manager.deps.json','NAT64Manager.runtimeconfig.json','System.ServiceProcess.ServiceController.dll') | ForEach-Object {Join-Path "$PSScriptRoot\out" $_}
    $name="NAT64Manager-$Version-win-x64.zip"
    Compress-Archive -LiteralPath $files -DestinationPath $name -Force
    $sum=(Get-FileHash $name).Hash.ToLowerInvariant()
    "$sum  $name" | Set-Content -Encoding ascii "$name.sha256"
}
