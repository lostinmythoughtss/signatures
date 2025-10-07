cls
cls

Write-Host ""
Write-Host @"
 ██████   █████  ███    ███     ██████   █████  ██████  ███████ ███████ ██████  
██   ██ ██   ██ ████  ████     ██   ██ ██   ██ ██   ██ ██      ██      ██   ██ 
██████  ███████ ██ ████ ██     ██████  ███████ ██████  ███████ █████   ██████  
██   ██ ██   ██ ██  ██  ██     ██      ██   ██ ██   ██      ██ ██      ██   ██ 
██████  ██   ██ ██      ██     ██      ██   ██ ██   ██ ███████ ███████ ██   ██ 
"@ -ForegroundColor Red
Write-Host ""
Write-Host "                                                                                    Professional Forensic Tool | @bloodlustf7"
Write-Host ""

# Admin check
if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {  
    Write-Host " [!] Administrator privileges required" -ForegroundColor Red
    Write-Host " [!] Please run as Administrator" -ForegroundColor Yellow
    exit
}

Write-Host " [~] Initializing BAM Analysis..." -ForegroundColor Cyan

function Get-SessionStartTime {
    try {
        $oldestLogon = Get-CimInstance -ClassName Win32_LogonSession | 
            Where-Object {$_.LogonType -eq 2 -or $_.LogonType -eq 10} | 
            Sort-Object -Property StartTime | 
            Select-Object -First 1
        return $oldestLogon.StartTime
    } catch {
        return $null
    }
}

function Get-DriveMappings {
    try {
        Add-Type -TypeDefinition @"
            using System;
            using System.Runtime.InteropServices;
            using System.Text;
            
            public class Kernel32 {
                [DllImport("kernel32.dll", SetLastError=true)]
                public static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);
            }
"@

        $MaxPath = 65536
        $StringBuilder = New-Object System.Text.StringBuilder($MaxPath)
        $driveMappings = @()
        
        Get-WmiObject Win32_Volume | Where-Object { $_.DriveLetter } | ForEach-Object {
            $returnLength = [Kernel32]::QueryDosDevice($_.DriveLetter, $StringBuilder, $MaxPath)
            if ($returnLength -gt 0) {
                $driveMappings += @{
                    DriveLetter = $_.DriveLetter
                    DevicePath = $StringBuilder.ToString().ToLower()
                }
            }
        }
        return $driveMappings
    } catch {
        return @()
    }
}

function ConvertTo-DrivePath {
    param ([string]$DevicePath, $DriveMappings)
    
    foreach ($mapping in $DriveMappings) {
        if ($DevicePath.StartsWith($mapping.DevicePath)) {
            return $DevicePath.Replace($mapping.DevicePath, $mapping.DriveLetter)
        }
    }
    return $DevicePath
}

function Get-CodeSignature {
    param ([string]$FilePath)
    
    if (-not (Test-Path $FilePath)) {
        return "File Missing"
    }
    
    try {
        $signature = Get-AuthenticodeSignature -FilePath $FilePath
        switch ($signature.Status) {
            'Valid' {
                if ($signature.SignerCertificate.Subject -match "Manthe Industries|Slinkware") {
                    return "Unsigned (Cheat Client)"
                }
                return "Verified"
            }
            'NotSigned' { return "Unsigned" }
            default { return "Invalid Signature" }
        }
    } catch {
        return "Check Failed"
    }
}

# Initialize analysis
Write-Host " [~] Gathering system information..." -ForegroundColor Cyan
$sessionStart = Get-SessionStartTime
$driveMaps = Get-DriveMappings

$ErrorActionPreference = 'SilentlyContinue'

# Ensure registry access
if (-not (Get-PSDrive -Name HKLM -PSProvider Registry -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name HKLM -PSProvider Registry -Root HKEY_LOCAL_MACHINE | Out-Null
}

# Collect user SIDs from BAM
Write-Host " [~] Scanning BAM registry entries..." -ForegroundColor Cyan
$bamPaths = @("bam", "bam\State")
$userSIDs = @()

foreach ($path in $bamPaths) {
    $fullPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$path\UserSettings\"
    if (Test-Path $fullPath) {
        $userSIDs += Get-ChildItem -Path $fullPath -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName
    }
}

if ($userSIDs.Count -eq 0) {
    Write-Host " [!] No BAM entries found" -ForegroundColor Red
    exit
}

# Get timezone information
$timeBias = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation" -ErrorAction SilentlyContinue).ActiveTimeBias

# Process BAM entries
Write-Host " [~] Processing execution data..." -ForegroundColor Cyan
$bamData = @()

foreach ($sid in $userSIDs) {
    foreach ($registryPath in @("HKLM:\SYSTEM\CurrentControlSet\Services\bam\", "HKLM:\SYSTEM\CurrentControlSet\Services\bam\state\")) {
        $userPath = "$registryPath\UserSettings\$sid"
        
        if (Test-Path $userPath) {
            $properties = Get-ItemProperty -Path $userPath -ErrorAction SilentlyContinue
            $propertyNames = $properties.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | Select-Object -ExpandProperty Name
            
            foreach ($property in $propertyNames) {
                $keyData = $properties.$property
                
                if ($keyData.Length -eq 24) {
                    $timestampHex = [System.BitConverter]::ToString($keyData[7..0]) -replace "-",""
                    $executionTime = [DateTime]::FromFileTimeUtc([Convert]::ToInt64($timestampHex, 16)).AddMinutes(-$timeBias)
                    
                    if ($executionTime -ge $sessionStart) {
                        $filePath = ConvertTo-DrivePath -DevicePath $property -DriveMappings $driveMaps
                        $fileName = Split-Path $filePath -Leaf
                        $signatureStatus = Get-CodeSignature -FilePath $filePath
                        
                        $bamData += [PSCustomObject]@{
                            Timestamp = $executionTime.ToString("yyyy-MM-dd HH:mm:ss")
                            FilePath = $filePath
                            Signature = $signatureStatus
                            FileName = $fileName
                        }
                    }
                }
            }
        }
    }
}

$ErrorActionPreference = 'Continue'

Write-Host " [+] Analysis complete: $($bamData.Count) entries found" -ForegroundColor Green

# Generate professional HTML report
$htmlReport = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BAM Analysis Report | F7 Forensics</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-primary: #0a0a0a;
            --bg-secondary: #1a1a1a;
            --bg-tertiary: #2a2a2a;
            --accent-red: #dc2626;
            --accent-red-light: #ef4444;
            --text-primary: #ffffff;
            --text-secondary: #a3a3a3;
            --text-muted: #737373;
            --border: #404040;
            --success: #16a34a;
            --warning: #eab308;
            --danger: #dc2626;
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Inter', sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
        }

        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 0 20px;
        }

        .header {
            background: var(--bg-secondary);
            border-bottom: 1px solid var(--border);
            padding: 2rem 0;
            text-align: center;
        }

        .logo {
            font-family: 'Courier New', monospace;
            color: var(--accent-red);
            font-size: 0.9rem;
            line-height: 1.4;
            margin-bottom: 1rem;
            white-space: pre;
        }

        .title {
            font-size: 2rem;
            font-weight: 700;
            margin-bottom: 0.5rem;
            background: linear-gradient(135deg, var(--accent-red), var(--accent-red-light));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .subtitle {
            color: var(--text-secondary);
            font-size: 1rem;
            font-weight: 400;
        }

        .stats-bar {
            background: var(--bg-secondary);
            padding: 1rem 0;
            border-bottom: 1px solid var(--border);
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
        }

        .stat-card {
            background: var(--bg-tertiary);
            padding: 1rem;
            border-radius: 8px;
            text-align: center;
            border-left: 4px solid var(--accent-red);
        }

        .stat-number {
            font-size: 1.5rem;
            font-weight: 700;
            color: var(--accent-red);
        }

        .stat-label {
            font-size: 0.875rem;
            color: var(--text-secondary);
            margin-top: 0.25rem;
        }

        .controls {
            padding: 1.5rem 0;
            background: var(--bg-secondary);
            border-bottom: 1px solid var(--border);
        }

        .search-box {
            position: relative;
            max-width: 400px;
            margin: 0 auto;
        }

        .search-input {
            width: 100%;
            padding: 0.75rem 1rem 0.75rem 2.5rem;
            background: var(--bg-primary);
            border: 1px solid var(--border);
            border-radius: 8px;
            color: var(--text-primary);
            font-size: 0.875rem;
            transition: all 0.2s;
        }

        .search-input:focus {
            outline: none;
            border-color: var(--accent-red);
            box-shadow: 0 0 0 3px rgba(220, 38, 38, 0.1);
        }

        .search-icon {
            position: absolute;
            left: 1rem;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-muted);
        }

        .table-container {
            padding: 2rem 0;
        }

        .data-table {
            width: 100%;
            background: var(--bg-secondary);
            border-radius: 12px;
            overflow: hidden;
            border: 1px solid var(--border);
        }

        .table-header {
            background: var(--bg-tertiary);
            border-bottom: 1px solid var(--border);
        }

        .table-header-row {
            display: grid;
            grid-template-columns: 180px 1fr 150px 200px;
            gap: 1px;
        }

        .table-header-cell {
            padding: 1rem;
            font-weight: 600;
            font-size: 0.875rem;
            color: var(--accent-red);
            text-transform: uppercase;
            letter-spacing: 0.5px;
            cursor: pointer;
            user-select: none;
            transition: background 0.2s;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }

        .table-header-cell:hover {
            background: var(--bg-primary);
        }

        .table-header-cell.sorted::after {
            content: '↕';
            font-size: 0.75rem;
        }

        .table-header-cell.asc::after {
            content: '↑';
        }

        .table-header-cell.desc::after {
            content: '↓';
        }

        .table-body {
            max-height: 600px;
            overflow-y: auto;
        }

        .table-row {
            display: grid;
            grid-template-columns: 180px 1fr 150px 200px;
            gap: 1px;
            border-bottom: 1px solid var(--border);
            transition: background 0.2s;
        }

        .table-row:hover {
            background: var(--bg-tertiary);
        }

        .table-cell {
            padding: 1rem;
            font-size: 0.875rem;
            display: flex;
            align-items: center;
        }

        .timestamp {
            color: var(--text-primary);
            font-family: 'Courier New', monospace;
            font-size: 0.8rem;
        }

        .file-path {
            color: var(--text-primary);
            word-break: break-all;
        }

        .file-name {
            color: var(--text-secondary);
            font-weight: 500;
        }

        .signature {
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .signature-verified {
            background: rgba(22, 163, 74, 0.2);
            color: var(--success);
            border: 1px solid var(--success);
        }

        .signature-unsigned {
            background: rgba(234, 179, 8, 0.2);
            color: var(--warning);
            border: 1px solid var(--warning);
        }

        .signature-cheat {
            background: rgba(220, 38, 38, 0.2);
            color: var(--danger);
            border: 1px solid var(--danger);
        }

        .signature-missing {
            background: rgba(115, 115, 115, 0.2);
            color: var(--text-muted);
            border: 1px solid var(--text-muted);
        }

        .footer {
            background: var(--bg-secondary);
            border-top: 1px solid var(--border);
            padding: 1.5rem 0;
            margin-top: 2rem;
        }

        .footer-content {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 1rem;
        }

        .footer-info {
            color: var(--text-secondary);
            font-size: 0.875rem;
        }

        .footer-links {
            display: flex;
            gap: 1.5rem;
        }

        .footer-link {
            color: var(--accent-red);
            text-decoration: none;
            font-size: 0.875rem;
            font-weight: 500;
            transition: color 0.2s;
        }

        .footer-link:hover {
            color: var(--accent-red-light);
        }

        .no-data {
            text-align: center;
            padding: 3rem;
            color: var(--text-muted);
            font-size: 1rem;
        }

        @media (max-width: 768px) {
            .table-header-row,
            .table-row {
                grid-template-columns: 150px 1fr 120px 150px;
            }
            
            .container {
                padding: 0 15px;
            }
            
            .title {
                font-size: 1.5rem;
            }
            
            .footer-content {
                flex-direction: column;
                text-align: center;
            }
        }
    </style>
</head>
<body>
    <div class="header">
        <div class="container">
            <div class="logo">██████   █████  ███    ███     ██████   █████  ██████  ███████ ███████ ██████  
██   ██ ██   ██ ████  ████     ██   ██ ██   ██ ██   ██ ██      ██      ██   ██ 
██████  ███████ ██ ████ ██     ██████  ███████ ██████  ███████ █████   ██████  
██   ██ ██   ██ ██  ██  ██     ██      ██   ██ ██   ██      ██ ██      ██   ██ 
██████  ██   ██ ██      ██     ██      ██   ██ ██   ██ ███████ ███████ ██   ██</div>
            <h1 class="title">BAM Execution Analysis</h1>
            <p class="subtitle">Professional Forensic Tool • Powered by F7 Security</p>
        </div>
    </div>

    <div class="stats-bar">
        <div class="container">
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-number" id="totalEntries">0</div>
                    <div class="stat-label">Total Entries</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number" id="verifiedFiles">0</div>
                    <div class="stat-label">Verified Files</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number" id="unsignedFiles">0</div>
                    <div class="stat-label">Unsigned Files</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number" id="suspiciousFiles">0</div>
                    <div class="stat-label">Suspicious Files</div>
                </div>
            </div>
        </div>
    </div>

    <div class="controls">
        <div class="container">
            <div class="search-box">
                <svg class="search-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                    <path d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"/>
                </svg>
                <input type="text" class="search-input" id="searchInput" placeholder="Search files, paths, or signatures...">
            </div>
        </div>
    </div>

    <div class="table-container">
        <div class="container">
            <div class="data-table">
                <div class="table-header">
                    <div class="table-header-row">
                        <div class="table-header-cell" data-sort="timestamp">Execution Time</div>
                        <div class="table-header-cell" data-sort="filePath">File Path</div>
                        <div class="table-header-cell" data-sort="signature">Signature Status</div>
                        <div class="table-header-cell" data-sort="fileName">File Name</div>
                    </div>
                </div>
                <div class="table-body" id="tableBody">
                    <!-- Data will be populated by JavaScript -->
                </div>
            </div>
        </div>
    </div>

    <div class="footer">
        <div class="container">
            <div class="footer-content">
                <div class="footer-info">
                    © 2024 F7 Security • Professional Forensic Analysis
                </div>
                <div class="footer-links">
                    <a href="https://github.com/lostinmythoughtss" class="footer-link" target="_blank">GitHub</a>
                    <a href="https://discord.gg/force7" class="footer-link" target="_blank">Discord</a>
                    <span class="footer-link">@bloodlustf7</span>
                </div>
            </div>
        </div>
    </div>

    <script>
        const entries = [
"@

foreach ($entry in $bamData) {
    $escapedTime = $entry.Timestamp.Replace("\", "\\")
    $escapedPath = $entry.FilePath.Replace("\", "\\")
    $escapedSignature = $entry.Signature.Replace("\", "\\")
    $escapedFileName = $entry.FileName.Replace("\", "\\")
    
    $htmlReport += @"
            {
                timestamp: "$escapedTime",
                filePath: "$escapedPath",
                signature: "$escapedSignature",
                fileName: "$escapedFileName"
            },
"@
}

$htmlReport += @"
        ];

        let currentSort = { field: 'timestamp', direction: 'desc' };
        let filteredEntries = [...entries];

        function getSignatureClass(signature) {
            if (signature.includes('Verified')) return 'signature-verified';
            if (signature.includes('Cheat')) return 'signature-cheat';
            if (signature.includes('Unsigned')) return 'signature-unsigned';
            return 'signature-missing';
        }

        function updateStats() {
            const total = filteredEntries.length;
            const verified = filteredEntries.filter(e => e.signature.includes('Verified')).length;
            const unsigned = filteredEntries.filter(e => e.signature.includes('Unsigned') && !e.signature.includes('Cheat')).length;
            const suspicious = filteredEntries.filter(e => e.signature.includes('Cheat') || e.signature.includes('Missing')).length;

            document.getElementById('totalEntries').textContent = total;
            document.getElementById('verifiedFiles').textContent = verified;
            document.getElementById('unsignedFiles').textContent = unsigned;
            document.getElementById('suspiciousFiles').textContent = suspicious;
        }

        function renderTable() {
            const tableBody = document.getElementById('tableBody');
            
            if (filteredEntries.length === 0) {
                tableBody.innerHTML = '<div class="no-data">No entries match your search criteria</div>';
                updateStats();
                return;
            }

            tableBody.innerHTML = filteredEntries.map(entry => `
                <div class="table-row">
                    <div class="table-cell timestamp">${entry.timestamp}</div>
                    <div class="table-cell file-path">${entry.filePath}</div>
                    <div class="table-cell">
                        <span class="signature ${getSignatureClass(entry.signature)}">${entry.signature}</span>
                    </div>
                    <div class="table-cell file-name">${entry.fileName}</div>
                </div>
            `).join('');

            updateStats();
        }

        function sortEntries(field, direction) {
            filteredEntries.sort((a, b) => {
                let aValue = a[field];
                let bValue = b[field];
                
                if (field === 'timestamp') {
                    aValue = new Date(aValue);
                    bValue = new Date(bValue);
                } else {
                    aValue = aValue.toLowerCase();
                    bValue = bValue.toLowerCase();
                }
                
                if (aValue < bValue) return direction === 'asc' ? -1 : 1;
                if (aValue > bValue) return direction === 'asc' ? 1 : -1;
                return 0;
            });
        }

        function applySort(field) {
            if (currentSort.field === field) {
                currentSort.direction = currentSort.direction === 'asc' ? 'desc' : 'asc';
            } else {
                currentSort.field = field;
                currentSort.direction = 'asc';
            }
            
            document.querySelectorAll('.table-header-cell').forEach(cell => {
                cell.classList.remove('sorted', 'asc', 'desc');
            });
            
            const currentCell = document.querySelector(`[data-sort="${field}"]`);
            currentCell.classList.add('sorted', currentSort.direction);
            
            sortEntries(currentSort.field, currentSort.direction);
            renderTable();
        }

        function applySearch() {
            const searchTerm = document.getElementById('searchInput').value.toLowerCase();
            
            if (searchTerm) {
                filteredEntries = entries.filter(entry => 
                    Object.values(entry).some(value => 
                        value.toLowerCase().includes(searchTerm)
                    )
                );
            } else {
                filteredEntries = [...entries];
            }
            
            sortEntries(currentSort.field, currentSort.direction);
            renderTable();
        }

        // Initialize
        document.addEventListener('DOMContentLoaded', () => {
            document.querySelectorAll('.table-header-cell').forEach(cell => {
                cell.addEventListener('click', () => {
                    applySort(cell.dataset.sort);
                });
            });

            document.getElementById('searchInput').addEventListener('input', applySearch);
            
            // Initial sort and render
            applySort('timestamp');
        });
    </script>
</body>
</html>
"@

# Save and open report
$reportPath = Join-Path $env:TEMP "F7_BAM_Analysis_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
$htmlReport | Out-File -FilePath $reportPath -Encoding UTF8

Write-Host " [+] Report generated: $reportPath" -ForegroundColor Green
Write-Host " [~] Opening report..." -ForegroundColor Cyan

Start-Process $reportPath

Write-Host ""
Write-Host " [✓] Analysis complete" -ForegroundColor Green
Write-Host " [i] Report saved to: $reportPath" -ForegroundColor Yellow
Write-Host ""
