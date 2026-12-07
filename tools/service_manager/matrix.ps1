param(
    [string]$PlatformTools = 'D:/develop/workspace/rust_workspace/elara_os/target/platform-tools'
)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
Set-Location -LiteralPath $taskRoot
$statusPath = Join-Path $taskRoot 'target/service-manager/matrix-status.json'
New-Item -ItemType Directory -Force -Path (Split-Path $statusPath -Parent) | Out-Null
$started = [DateTimeOffset]::Now.ToString('o')
$phases = @('policy', 'windows', 'build-kernel', 'baremetal', 'baremetal-sse', 'linux', 'negative', 'compatibility', 'report')
$completed = @()
function Publish-Status([string]$state, [string]$phase, [int]$code) {
    $value = [ordered]@{
        schema = 'elara.service-manager.matrix.v1'
        state = $state
        pid = $PID
        started_at = $started
        updated_at = [DateTimeOffset]::Now.ToString('o')
        phase = $phase
        completed = $completed
        phases = $phases
        exit_code = $code
    }
    [IO.File]::WriteAllText($statusPath, ($value | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
}
try {
    foreach ($phase in $phases) {
        Publish-Status 'running' $phase -1
        Write-Output "MATRIX_PHASE $phase"
        python -X utf8 -B -u tools/service_manager/acceptance.py $phase --platform-tools $PlatformTools
        $code = $LASTEXITCODE
        Write-Output "MATRIX_PHASE_EXIT $phase $code"
        if ($code -ne 0) {
            Publish-Status 'failed' $phase $code
            exit $code
        }
        $completed += $phase
    }
    Publish-Status 'completed' 'report' 0
    Write-Output 'SERVICE_MATRIX_COMPLETE'
} catch {
    Publish-Status 'failed' $phase 1
    throw
}
