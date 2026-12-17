# VulnWatch — lancement quotidien du pipeline (utilisé par le Planificateur de tâches Windows).
#
# 1. démarre Docker Desktop s'il ne tourne pas, puis SeaweedFS ;
# 2. lance le pipeline complet (python pipeline.py run) : seules les nouveautés sont traitées ;
# 3. régénère les fichiers du tableau de bord (analyses/export_dashboard.py).
# Chaque lancement écrit son journal dans logs\pipeline_AAAA-MM-JJ.log (jamais versionné).
#
# Lancement à la main :  powershell -ExecutionPolicy Bypass -File scripts\run_daily.ps1

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
New-Item -ItemType Directory -Force (Join-Path $root "logs") | Out-Null
$log = Join-Path $root ("logs\pipeline_{0}.log" -f (Get-Date -Format "yyyy-MM-dd"))
$env:PYTHONIOENCODING = "utf-8"

function Write-Log([string]$msg) {
    $line = "{0}  {1}" -f (Get-Date -Format "HH:mm:ss"), $msg
    Add-Content -Path $log -Value $line -Encoding utf8
    Write-Output $line
}

function Test-Docker {
    docker version --format "{{.Server.Version}}" *> $null
    return ($LASTEXITCODE -eq 0)
}

Write-Log "=== Lancement quotidien VulnWatch ==="

# 1. Docker Desktop
if (-not (Test-Docker)) {
    $desktop = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    if (Test-Path $desktop) {
        Write-Log "Docker ne répond pas : démarrage de Docker Desktop"
        Start-Process $desktop
    }
    $deadline = (Get-Date).AddMinutes(5)
    while (-not (Test-Docker) -and (Get-Date) -lt $deadline) { Start-Sleep 10 }
}
if (-not (Test-Docker)) {
    Write-Log "ÉCHEC : le moteur Docker n'a pas démarré en 5 minutes. Redémarrer le PC puis relancer ce script."
    exit 1
}
Write-Log "Docker prêt"

# 2. SeaweedFS
docker compose up -d --pull never 2>&1 | ForEach-Object { Write-Log "  $_" }
$deadline = (Get-Date).AddMinutes(3)
do {
    Start-Sleep 5
    $health = docker inspect -f "{{.State.Health.Status}}" vulnwatch-seaweedfs 2>$null
} while ($health -ne "healthy" -and (Get-Date) -lt $deadline)
if ($health -ne "healthy") {
    Write-Log "ÉCHEC : SeaweedFS n'est pas « healthy » (état : $health). Voir : docker logs vulnwatch-seaweedfs"
    exit 2
}
Write-Log "SeaweedFS prêt"

# 3. Pipeline puis fichiers du tableau de bord
$python = Join-Path $root ".venv\Scripts\python.exe"
& $python pipeline.py run 2>&1 | ForEach-Object { Write-Log "  $_" }
$code = $LASTEXITCODE
if ($code -ne 0) {
    Write-Log "ÉCHEC : pipeline.py run a renvoyé le code $code"
    exit 3
}
& $python analyses\export_dashboard.py 2>&1 | ForEach-Object { Write-Log "  $_" }
Write-Log "=== Terminé avec succès ==="
exit 0
