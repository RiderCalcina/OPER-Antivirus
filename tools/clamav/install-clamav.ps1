<#
.SYNOPSIS
Verifica o instala los binarios oficiales de ClamAV para Windows.
#>
$ErrorActionPreference = 'Stop'

$candidates = @(
    (Join-Path $env:ProgramFiles 'ClamAV'),
    (Join-Path ${env:ProgramFiles(x86)} 'ClamAV'),
    (Join-Path $env:ProgramData 'OpenPER\clamav'),
    'C:\ClamAV'
)

foreach ($dir in $candidates) {
    if ($dir -and (Test-Path (Join-Path $dir 'clamscan.exe')) -and (Test-Path (Join-Path $dir 'freshclam.exe'))) {
        Write-Host "ClamAV ya disponible en: $dir"
        & (Join-Path $dir 'clamscan.exe') --version
        exit 0
    }
}

Write-Host "ClamAV no encontrado. Instalando Cisco.ClamAV mediante winget..."
winget install --id Cisco.ClamAV --exact --accept-source-agreements --accept-package-agreements
if ($LASTEXITCODE -ne 0) {
    throw "No se pudo instalar ClamAV mediante winget (código $LASTEXITCODE)."
}
Write-Host "Instalación de ClamAV completada."
