# Run from PowerShell with Rust MSVC, Visual Studio C++ tools and native Perl.
$ErrorActionPreference = 'Stop'
$previous = @{}
foreach ($name in 'PATH','LIB','INCLUDE','VCINSTALLDIR','VSCMD_ARG_TGT_ARCH','GPUI_FXC_PATH') {
    $previous[$name] = [Environment]::GetEnvironmentVariable($name)
}
Push-Location $PSScriptRoot
try {
    # Use the unpacked Microsoft.Windows.SDK.CPP NuGet packages when present.
    $sdk = "$PSScriptRoot\target\microsoft.windows.sdk.cpp\c"
    $libs = "$PSScriptRoot\target\microsoft.windows.sdk.cpp.x64\c"
    if ((Test-Path "$sdk\Include") -and (Test-Path "$libs\um\x64")) {
        $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
        $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        $vc = (Get-ChildItem "$vs\VC\Tools\MSVC" -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
        $version = (Get-ChildItem "$sdk\Include" -Directory | Sort-Object Name -Descending | Select-Object -First 1).Name
        $inc = "$sdk\Include\$version"
        $env:PATH = "$vc\bin\Hostx64\x64;$sdk\bin\$version\x64;$env:PATH"
        $env:LIB = "$vc\lib\x64;$libs\um\x64;$libs\ucrt\x64"
        $env:INCLUDE = "$vc\include;$inc\ucrt;$inc\um;$inc\shared;$inc\winrt"
        $env:VCINSTALLDIR = "$vc\"
        $env:VSCMD_ARG_TGT_ARCH = 'x64'
        if (-not $env:GPUI_FXC_PATH -and (Test-Path "$sdk\bin\$version\x64\fxc.exe")) {
            $env:GPUI_FXC_PATH = "$sdk\bin\$version\x64\fxc.exe"
        }
    }
    if (-not (Get-Command perl.exe -ErrorAction SilentlyContinue)) {
        $perl = Get-Item 'C:\texlive\*\tlpkg\tlperl\bin\perl.exe' -ErrorAction SilentlyContinue | Select-Object -Last 1
        if ($perl) { $env:PATH = "$($perl.DirectoryName);$env:PATH" }
    }
    if ($args -contains "-Test") {
        $testArgs = @($args | Where-Object { $_ -ne "-Test" })
        cargo test --locked @testArgs
    } else {
        cargo build --locked @args
    }
    if ($LASTEXITCODE) { throw 'Cargo build failed' }
} finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name])
    }
    Pop-Location
}
