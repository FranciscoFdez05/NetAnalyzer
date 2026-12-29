# Genera el portable y el instalador de Windows a partir de un NetAnalyzer.exe ya compilado.
#   installer\package.ps1 -Arch x64 -Exe build\Release\NetAnalyzer.exe -Iscc "C:\...\ISCC.exe" -Out dist
param(
    [Parameter(Mandatory)][ValidateSet("x64", "x86", "arm64")][string]$Arch,
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Iscc,
    [string]$Out = "dist"
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot
$version = [regex]::Match((Get-Content -Raw "$root\CMakeLists.txt"), "project\(NetAnalyzer VERSION (\d+\.\d+\.\d+)").Groups[1].Value
if (-not $version) { throw "No se encontro la version en CMakeLists.txt" }

New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$Exe = (Resolve-Path $Exe).Path

# La arquitectura del .exe tiene que ser la del nombre del archivo.
$bytes = [IO.File]::ReadAllBytes($Exe)
$machine = [BitConverter]::ToUInt16($bytes, [BitConverter]::ToInt32($bytes, 0x3C) + 4)
$expected = @{ x64 = 0x8664; x86 = 0x14C; arm64 = 0xAA64 }[$Arch]
if ($machine -ne $expected) { throw ("Arquitectura inesperada: 0x{0:X}" -f $machine) }

Copy-Item $Exe "$Out\NetAnalyzer-$version-win-$Arch-portable.exe" -Force
& $Iscc /Qp "/DAppVersion=$version" "/DArch=$Arch" "/DExe=$Exe" "/O$Out" "$PSScriptRoot\netanalyzer.iss"
if ($LASTEXITCODE) { throw "ISCC termino con el codigo $LASTEXITCODE" }

foreach ($f in Get-ChildItem $Out -Filter "NetAnalyzer-$version-win-$Arch-*.exe") {
    $v = $f.VersionInfo
    "{0}: {1} | {2} | {3} | {4}" -f $f.Name, $v.ProductName.Trim(), $v.ProductVersion.Trim(), $v.CompanyName.Trim(), $v.LegalCopyright.Trim()
    if ($v.ProductVersion.Trim() -ne $version -or $v.CompanyName.Trim() -ne "FranciscoFdez05") { throw "Metadatos incorrectos en $($f.Name)" }
}
