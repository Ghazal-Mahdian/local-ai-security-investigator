# Start the Local AI Security Investigator
Set-Location $PSScriptRoot

Write-Host "1/4 Checking Docker..."
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Docker is not running. Open Docker Desktop, wait for 'Engine running', then run this again." -ForegroundColor Red
    exit 1
}

Write-Host "2/4 Checking Ollama..."
try {
    $null = Invoke-RestMethod http://localhost:11434/api/tags -TimeoutSec 5
} catch {
    Write-Host "Ollama is not running. Start Ollama from the Start menu, then run this again." -ForegroundColor Red
    exit 1
}

Write-Host "3/4 Starting n8n (http://localhost:5678)..."
docker compose -f n8n\docker-compose.yml up -d

Write-Host "4/4 Starting the API (http://localhost:8000/docs). Press Ctrl+C to stop."
.\.venv\Scripts\python.exe -m uvicorn investigator.api:app --host 0.0.0.0 --port 8000