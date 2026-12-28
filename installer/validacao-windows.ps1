<#
.SYNOPSIS
  Validacao do instalador do ORCS num Windows real (runner do GitHub Actions
  ou maquina fisica/VM), rodando como administrador.

.DESCRIPTION
  Passos, cada um com PASS/FAIL no log:
    1. SHA256 do instalador (parametro ou SHA256SUMS.txt ao lado dele)
    2. Instalacao silenciosa (Inno Setup: /VERYSILENT)
    3. Tarefa agendada ORCS instalada e Python embutido respondendo
    4. doctor e selftest --firewall
    5. Bloqueio de IP de documentacao (192.0.2.250) e remocao
    6. Isolamento curto: regras ORCS_ISOLATION_* aplicadas, saida cortada,
       restore manual devolve a rede
    7. Isolamento com prazo de 30 s: restauracao automatica (failsafe)
    8. Desinstalacao silenciosa e conferencia de limpeza (tarefa, regras,
       politica do firewall de volta ao estado inicial)

  Seguranca: o bloco finally SEMPRE tenta restore-network, unblock e, se a
  desinstalacao nao tiver rodado, desinstala. Nunca termina com a rede isolada
  por este script. Codigo de saida 0 so se todos os passos passarem.

  AVISO: os passos 6 e 7 cortam a rede da maquina por segundos. Num runner do
  GitHub isso interrompe o heartbeat do agente durante o isolamento; ele
  reconecta apos a restauracao. Nao rode numa maquina em uso sem avisar.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File validacao-windows.ps1 `
      -InstallerPath .\ORCS-Setup.exe -ExpectedSha256 <hash>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InstallerPath,
    [string]$ExpectedSha256 = "",
    [string]$LogPath = "",
    [switch]$SkipAutoRestoreWait
)

$ErrorActionPreference = "Continue"
$script:Results = @()
$script:Installed = $false
$script:Uninstalled = $false
$InstallDir = Join-Path $env:ProgramFiles "ORCS"
$OrcsHome = Join-Path $env:ProgramData "ORCS"
$Python = Join-Path $InstallDir "python\python.exe"
$Launcher = Join-Path $InstallDir "code\launcher.py"
$DocIp = "192.0.2.250"   # RFC 5737: IP de documentacao, nunca roteado

if (-not $LogPath) {
    $LogPath = Join-Path (Get-Location) "validacao-windows.log"
}
$script:LogFile = $LogPath
"" | Set-Content -Path $script:LogFile -Encoding ascii

function Write-Log([string]$Text) {
    $line = "[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Text
    Write-Host $line
    Add-Content -Path $script:LogFile -Value $line -Encoding ascii
}

function Step([string]$Name, [scriptblock]$Body) {
    Write-Log "== $Name"
    try {
        $detail = & $Body
        $script:Results += [pscustomobject]@{ Step = $Name; Result = "PASS"; Detail = "$detail" }
        Write-Log "PASS: $Name $detail"
    } catch {
        $script:Results += [pscustomobject]@{ Step = $Name; Result = "FAIL"; Detail = $_.Exception.Message }
        Write-Log "FAIL: $Name - $($_.Exception.Message)"
    }
}

function Assert([bool]$Cond, [string]$Msg) {
    if (-not $Cond) { throw $Msg }
}

function Invoke-Orcs([string[]]$OrcsArgs) {
    $out = & $Python -I $Launcher --home $OrcsHome @OrcsArgs 2>&1 | Out-String
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out.Trim() }
}

function Get-FirewallPolicy {
    $out = netsh advfirewall show allprofiles firewallpolicy 2>&1 | Out-String
    return $out
}

function Test-OrcsRule([string]$Name) {
    netsh advfirewall firewall show rule name=$Name 2>&1 | Out-Null
    return ($LASTEXITCODE -eq 0)
}

function Test-Tcp([string]$Ip, [int]$Port, [int]$TimeoutMs) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Ip, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $client.EndConnect($iar)
        return $client.Connected
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

$policyBefore = Get-FirewallPolicy
Write-Log "ORCS validacao Windows - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Log "Instalador: $InstallerPath"
Write-Log "Politica do firewall antes: $($policyBefore -replace '\s+', ' ')"

try {
    Step "admin" {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        Assert ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) `
            "precisa rodar como administrador"
        "ok"
    }

    Step "sha256" {
        Assert (Test-Path $InstallerPath) "instalador nao encontrado: $InstallerPath"
        $expected = $ExpectedSha256.Trim().ToLower()
        if (-not $expected) {
            $sums = Join-Path (Split-Path -Parent (Resolve-Path $InstallerPath)) "SHA256SUMS.txt"
            if (Test-Path $sums) {
                $name = Split-Path -Leaf $InstallerPath
                foreach ($line in Get-Content $sums) {
                    if ($line -match "^([0-9a-fA-F]{64})\s+\*?$([regex]::Escape($name))\s*$") {
                        $expected = $Matches[1].ToLower()
                    }
                }
            }
        }
        $actual = (Get-FileHash $InstallerPath -Algorithm SHA256).Hash.ToLower()
        Write-Log "SHA256 calculado: $actual"
        if ($expected) {
            Assert ($actual -eq $expected) "hash difere do esperado ($expected)"
            "confere com o esperado"
        } else {
            "sem hash esperado para conferir (calculado registrado no log)"
        }
    }

    Step "instalar silencioso" {
        $installLog = Join-Path (Split-Path -Parent $script:LogFile) "orcs-install.log"
        $p = Start-Process -FilePath $InstallerPath -Wait -PassThru -ArgumentList @(
            "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/LOG=$installLog")
        Assert ($p.ExitCode -eq 0) "instalador saiu com codigo $($p.ExitCode) (log: $installLog)"
        $script:Installed = $true
        Assert (Test-Path $Python) "python embutido nao encontrado em $Python"
        Assert (Test-Path $Launcher) "launcher nao encontrado em $Launcher"
        "exit 0, arquivos no lugar"
    }

    Step "tarefa agendada e versao" {
        $task = Get-ScheduledTask -TaskName "ORCS" -ErrorAction SilentlyContinue
        Assert ($null -ne $task) "tarefa agendada ORCS nao existe"
        $v = Invoke-Orcs @("--version")
        Assert ($v.ExitCode -eq 0) "--version falhou: $($v.Output)"
        "tarefa $($task.State), $($v.Output)"
    }

    Step "doctor" {
        $d = Invoke-Orcs @("doctor")
        Write-Log $d.Output
        # doctor sai 1 quando acha problema (ex.: modelo ainda nao aprendido
        # numa maquina nova); o passo prova que ele executa e diagnostica.
        Assert ($d.ExitCode -in 0, 1) "doctor saiu com codigo $($d.ExitCode)"
        "executou (exit $($d.ExitCode))"
    }

    Step "selftest --firewall" {
        $s = Invoke-Orcs @("selftest", "--firewall")
        Write-Log $s.Output
        Assert ($s.ExitCode -eq 0) "selftest falhou (exit $($s.ExitCode))"
        "ok"
    }

    Step "bloquear e desbloquear IP de documentacao" {
        $b = Invoke-Orcs @("block", $DocIp, "--timeout", "120")
        Assert ($b.ExitCode -eq 0) "block falhou: $($b.Output)"
        Assert (Test-OrcsRule "ORCS_BLOCK_OUT_0") "regra ORCS_BLOCK_OUT_0 nao apareceu"
        $u = Invoke-Orcs @("unblock", $DocIp)
        Assert ($u.ExitCode -eq 0) "unblock falhou: $($u.Output)"
        Assert (-not (Test-OrcsRule "ORCS_BLOCK_OUT_0")) "regra ORCS_BLOCK_OUT_0 continuou apos unblock"
        "regra criada e removida"
    }

    Step "isolamento curto + restore manual" {
        $i = Invoke-Orcs @("isolate", "--timeout", "120", "--yes")
        Assert ($i.ExitCode -eq 0) "isolate falhou: $($i.Output)"
        try {
            Assert (Test-OrcsRule "ORCS_ISOLATION_BLOCK_OUT_0") `
                "regra ORCS_ISOLATION_BLOCK_OUT_0 nao apareceu"
            Assert ((Get-FirewallPolicy) -match "blockoutbound") `
                "politica blockoutbound nao ficou ativa"
            $connected = Test-Tcp "1.1.1.1" 443 3000
            Assert (-not $connected) "saida para 1.1.1.1:443 continuou aberta durante o isolamento"
        } finally {
            $r = Invoke-Orcs @("restore-network")
            Write-Log "restore-network: exit $($r.ExitCode) $($r.Output)"
        }
        Assert (-not (Test-OrcsRule "ORCS_ISOLATION_BLOCK_OUT_0")) `
            "regra de isolamento continuou apos restore"
        "isolou, cortou a saida e restaurou"
    }

    if (-not $SkipAutoRestoreWait) {
        Step "isolamento com prazo restaura sozinho" {
            $i = Invoke-Orcs @("isolate", "--timeout", "30", "--yes")
            Assert ($i.ExitCode -eq 0) "isolate falhou: $($i.Output)"
            Assert (Test-OrcsRule "ORCS_ISOLATION_BLOCK_OUT_0") "regra nao apareceu"
            $deadline = (Get-Date).AddSeconds(90)
            $restored = $false
            while ((Get-Date) -lt $deadline) {
                Start-Sleep -Seconds 5
                if (-not (Test-OrcsRule "ORCS_ISOLATION_BLOCK_OUT_0")) {
                    $restored = $true
                    break
                }
            }
            Assert $restored "rede nao voltou sozinha em 90 s (prazo era 30 s)"
            "failsafe restaurou dentro do prazo"
        }
    }

    Step "desinstalar silencioso e limpar" {
        $uninstaller = Join-Path $InstallDir "unins000.exe"
        Assert (Test-Path $uninstaller) "desinstalador nao encontrado: $uninstaller"
        $p = Start-Process -FilePath $uninstaller -Wait -PassThru -ArgumentList @(
            "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
        Assert ($p.ExitCode -eq 0) "desinstalador saiu com codigo $($p.ExitCode)"
        $script:Uninstalled = $true
        Start-Sleep -Seconds 3
        $task = Get-ScheduledTask -TaskName "ORCS" -ErrorAction SilentlyContinue
        Assert ($null -eq $task) "tarefa ORCS continuou apos desinstalar"
        foreach ($rule in "ORCS_ISOLATION_BLOCK_OUT_0", "ORCS_BLOCK_OUT_0") {
            Assert (-not (Test-OrcsRule $rule)) "regra $rule continuou apos desinstalar"
        }
        $policyAfter = Get-FirewallPolicy
        $wasBlocked = $policyBefore -match "blockoutbound"
        $isBlocked = $policyAfter -match "blockoutbound"
        Assert ($wasBlocked -eq $isBlocked) `
            "politica do firewall nao voltou ao estado inicial"
        "tarefa, regras e politica limpos"
    }
} finally {
    # Nunca terminar com a rede isolada ou IP bloqueado por este script.
    if ($script:Installed -and (Test-Path $Python) -and (Test-Path $Launcher)) {
        try {
            $r = Invoke-Orcs @("restore-network")
            Write-Log "finally restore-network: exit $($r.ExitCode)"
            $u = Invoke-Orcs @("unblock")
            Write-Log "finally unblock: exit $($u.ExitCode)"
        } catch {
            Write-Log "finally: falha ao restaurar rede: $($_.Exception.Message)"
        }
        if (-not $script:Uninstalled) {
            $uninstaller = Join-Path $InstallDir "unins000.exe"
            if (Test-Path $uninstaller) {
                try {
                    $p = Start-Process -FilePath $uninstaller -Wait -PassThru -ArgumentList @(
                        "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
                    Write-Log "finally desinstalar: exit $($p.ExitCode)"
                } catch {
                    Write-Log "finally: falha ao desinstalar: $($_.Exception.Message)"
                }
            }
        }
    }
    # Ultima linha de defesa: apagar regras nossas que tenham sobrado.
    foreach ($kind in "ORCS_ISOLATION_BLOCK", "ORCS_ISOLATION_ALLOW", "ORCS_BLOCK") {
        for ($i = 0; $i -lt 16; $i++) {
            foreach ($d in "OUT", "IN") {
                netsh advfirewall firewall delete rule name="${kind}_${d}_${i}" 2>&1 | Out-Null
            }
        }
    }
}

Write-Log "== Resumo"
$failed = 0
foreach ($r in $script:Results) {
    Write-Log ("{0}: {1} {2}" -f $r.Result, $r.Step, $r.Detail)
    if ($r.Result -eq "FAIL") { $failed++ }
}
if ($failed -gt 0) {
    Write-Log "RESULTADO: FAIL ($failed passo(s))"
    exit 1
}
Write-Log "RESULTADO: PASS (todos os passos)"
exit 0
