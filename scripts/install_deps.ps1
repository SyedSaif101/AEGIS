# Sequential, small-batch dependency installation into the E: venv. One pip at a time.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$env:PIP_CACHE_DIR = "E:\AI\Cache\Pip"
$env:TEMP = "E:\AI\Cache\tmp"; $env:TMP = "E:\AI\Cache\tmp"
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
$py = Join-Path $root ".venv\Scripts\python.exe"
$log = Join-Path $root "logs\install_deps.log"
New-Item -ItemType Directory -Force (Join-Path $root "logs") | Out-Null
$batches = @(
  @("python-evtx", "requests", "psutil"),
  @("qdrant-client"),
  @("pysigma"),
  @("langgraph", "langgraph-checkpoint-sqlite"),
  @("langchain-ollama"),
  @("fastapi", "uvicorn", "httpx"),
  @("matplotlib", "plotly"),
  @("streamlit")
)
foreach ($b in $batches) {
  "=== $($b -join ' ') $(Get-Date -Format s)" | Add-Content $log
  & $py -m pip install --default-timeout 60 --retries 5 @b 2>&1 | Add-Content $log
  "exit=$LASTEXITCODE" | Add-Content $log
}
"=== ALL DONE $(Get-Date -Format s)" | Add-Content $log
