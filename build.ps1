# ------------------------------------------------------------------------------
# build.ps1 - Empaqueta la Lambda a mano (Opcion B).
#
# Instala las dependencias (Flask + apig-wsgi) y copia el codigo en build/, y
# luego comprime todo en lambda_src.zip. Flask y apig-wsgi son Python puro, asi
# que el pip de Windows produce un zip valido para el runtime Linux de Lambda.
#
# Ejecuta esto ANTES de 'terraform apply' cada vez que cambies el codigo de
# src/ o las dependencias de requirements.txt:
#
#   .\build.ps1
#   terraform apply
#
# Requiere PowerShell (nativo en Windows) y pip en el PATH.
# ------------------------------------------------------------------------------
$ErrorActionPreference = "Stop"

# Trabaja siempre relativo a la carpeta del script, no al directorio actual.
$root  = $PSScriptRoot
$build = Join-Path $root "build"
$zip   = Join-Path $root "lambda_src.zip"

Write-Host "==> Limpiando build/ anterior"
Remove-Item -Recurse -Force $build -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $build | Out-Null

Write-Host "==> Instalando dependencias en build/"
pip install -r (Join-Path $root "requirements.txt") --target $build --quiet
if ($LASTEXITCODE -ne 0) { throw "pip install fallo (exit $LASTEXITCODE)" }

Write-Host "==> Copiando codigo de src/"
Copy-Item (Join-Path $root "src\*.py") $build

Write-Host "==> Comprimiendo en lambda_src.zip"
Remove-Item -Force $zip -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $build "*") -DestinationPath $zip -Force

Write-Host "==> Listo: $zip"
