# Builds "PC Sweep.exe" with the C# compiler that ships with Windows. Nothing to install.
param([switch]$Test, [string]$Out = 'PC Sweep.exe')
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$fw = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$common = @('/nologo', '/platform:x64', '/optimize+', '/warn:4', '/codepage:65001', "/lib:$fw\WPF",
  '/r:PresentationFramework.dll', '/r:PresentationCore.dll', '/r:WindowsBase.dll', '/r:System.Xaml.dll', '/r:System.Windows.Forms.dll', '/r:UIAutomationTypes.dll', '/r:UIAutomationProvider.dll',
  '/res:src\Theme.xaml,Theme.xaml', '/res:src\Shell.xaml,Shell.xaml', '/res:src\Review.xaml,Review.xaml', '/res:src\Confirm.xaml,Confirm.xaml', '/res:src\app.ico,app.ico')
$sources = @('src\Engine.cs', 'src\Defender.cs', 'src\App.cs')
if ($Test) {
  & "$fw\csc.exe" @common '/target:exe' '/main:PcSweep.Tests' '/out:tests\Tests.exe' @sources 'tests\Tests.cs'
} else {
  & "$fw\csc.exe" @common '/target:winexe' '/main:PcSweep.Program' '/win32manifest:src\app.manifest' '/win32icon:src\app.ico' "/out:$Out" @sources
}
if ($LASTEXITCODE) { throw 'Build failed' }
