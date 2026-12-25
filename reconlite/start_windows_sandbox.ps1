$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$inputFolder = Join-Path $env:TEMP 'ReconLite-Sandbox-Input'
$outputFolder = Join-Path $projectRoot 'SandboxResults'
$wsbPath = Join-Path $projectRoot 'ReconLite-Sandbox.wsb'

$required = @('main.py', 'requirements.txt', 'reconlite', 'run_in_sandbox.cmd')
foreach ($item in $required) {
    if (-not (Test-Path (Join-Path $projectRoot $item))) {
        throw "Required file or directory not found: $item"
    }
}

if (Test-Path $inputFolder) {
    Remove-Item $inputFolder -Recurse -Force
}
New-Item -ItemType Directory -Path $inputFolder | Out-Null
Copy-Item (Join-Path $projectRoot 'main.py') $inputFolder
Copy-Item (Join-Path $projectRoot 'requirements.txt') $inputFolder
Copy-Item (Join-Path $projectRoot 'run_in_sandbox.cmd') $inputFolder
Copy-Item (Join-Path $projectRoot 'reconlite') $inputFolder -Recurse
New-Item -ItemType Directory -Path $outputFolder -Force | Out-Null

$escapedInput = [System.Security.SecurityElement]::Escape($inputFolder)
$escapedOutput = [System.Security.SecurityElement]::Escape($outputFolder)

$configuration = @"
<Configuration>
  <vGPU>Disable</vGPU>
  <Networking>Enable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$escapedInput</HostFolder>
      <SandboxFolder>C:\ReconLite</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$escapedOutput</HostFolder>
      <SandboxFolder>C:\ReconLiteOutput</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c C:\ReconLite\run_in_sandbox.cmd</Command>
  </LogonCommand>
</Configuration>
"@

Set-Content -Path $wsbPath -Value $configuration -Encoding UTF8

$windowsSandbox = Get-Command 'WindowsSandbox.exe' -ErrorAction SilentlyContinue
if (-not $windowsSandbox) {
    Write-Host 'Windows Sandbox was not found.' -ForegroundColor Yellow
    Write-Host 'Enable Windows Sandbox in Windows Features and restart your PC.'
    Write-Host "Configuration file created: $wsbPath"
    exit 1
}

Write-Host 'Starting ReconLite in Windows Sandbox...' -ForegroundColor Green
Write-Host "Sandbox code directory: $inputFolder (read-only access)"
Write-Host "Separate report directory: $outputFolder (write access)"
Start-Process -FilePath $windowsSandbox.Source -ArgumentList "`"$wsbPath`""
