# TriadSec - One-Click Setup Script
# Run this in PowerShell after installing Python

Write-Host "=== TriadSec Incident Responder Setup ===" -ForegroundColor Cyan

# Step 1: Check Python
Write-Host "`n[1/4] Checking Python..." -ForegroundColor Yellow
try {
    $pyVersion = python --version 2>&1
    Write-Host "  Found: $pyVersion" -ForegroundColor Green
} catch {
    Write-Host "  ERROR: Python not found! Install it first:" -ForegroundColor Red
    Write-Host "  https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe" -ForegroundColor White
    Write-Host "  Make sure to check 'Add Python to PATH' during install!" -ForegroundColor White
    exit 1
}

# Step 2: Create venv
Write-Host "`n[2/4] Creating virtual environment..." -ForegroundColor Yellow
python -m venv d:\TriadSec\.venv
d:\TriadSec\.venv\Scripts\Activate.ps1
Write-Host "  Virtual environment activated" -ForegroundColor Green

# Step 3: Install dependencies
Write-Host "`n[3/4] Installing dependencies..." -ForegroundColor Yellow
pip install -r d:\TriadSec\requirements.txt

# Step 4: Launch
Write-Host "`n[4/4] Launching ADK Web UI..." -ForegroundColor Yellow
Write-Host "  Open http://localhost:8000 in your browser" -ForegroundColor Cyan
Write-Host "  Select 'incident_responder' from the dropdown" -ForegroundColor Cyan
Write-Host "  Paste the contents of sample_logs\sample_alert.txt to test" -ForegroundColor Cyan
Write-Host ""
adk web
