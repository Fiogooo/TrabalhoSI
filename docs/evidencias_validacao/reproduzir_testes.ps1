<#
.SYNOPSIS
    Reproduz de ponta a ponta a Validacao Cruzada (Grupo 5) da ferramenta
    sabrinafrazao/trabalho-seguranca (tag v1.0-entrega).

.DESCRIPTION
    Executa do zero, em um diretorio de trabalho isolado fora dos repositorios:
      - Descoberta automatica de Python real (evitando stub WindowsApps) e OpenSSL
        (preferindo Git MinGW64, com fallback documentado para hashlib/cryptography);
      - Clones limpos na tag v1.0-entrega do repositorio avaliado e do TrabalhoSI;
      - Matriz obrigatoria completa: T01 a T08;
      - 8 cenarios complementares de robustez (38 comandos incluindo preparacao);
      - Auditoria anti-vazamento de chaves privadas nas evidencias;
      - Comprovacao de integridade do repositorio avaliado (git status limpo).

.PARAMETER WorkDir
    Diretorio isolado onde os clones, artefatos e evidencias serao gravados.
    Padrao: pasta temporaria em $env:TEMP fora de qualquer repositorio Git.

.PARAMETER AvaliadoRepo
    URL ou caminho Git do repositorio avaliado.
    Padrao: https://github.com/sabrinafrazao/trabalho-seguranca.git

.PARAMETER TrabalhoSiRepo
    URL ou caminho Git do repositorio do Grupo 5 usado no T08.
    Padrao: https://github.com/Fiogooo/TrabalhoSI.git

.PARAMETER Tag
    Tag Git a validar em ambos os repositorios. Padrao: v1.0-entrega.
#>
[CmdletBinding()]
param(
    [string]$WorkDir = (Join-Path ([System.IO.Path]::GetTempPath()) ("validacao-cruzada-si-" + (Get-Date -Format "yyyyMMdd-HHmmss"))),
    [string]$AvaliadoRepo = "https://github.com/sabrinafrazao/trabalho-seguranca.git",
    [string]$TrabalhoSiRepo = "https://github.com/Fiogooo/TrabalhoSI.git",
    [string]$Tag = "v1.0-entrega"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Utilitarios de execucao segura, gravacao UTF-8 e validacao
# ---------------------------------------------------------------------------
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$script:SummaryRows = New-Object System.Collections.Generic.List[object]
$script:PrivateKeyFiles = New-Object System.Collections.Generic.List[string]
$script:HasFailure = $false

function Write-Utf8File {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Content, $Utf8NoBom)
}

function Format-WinArg {
    param([AllowEmptyString()][string]$Arg)
    if ($null -eq $Arg -or $Arg.Length -eq 0) {
        return '""'
    }
    if ($Arg -notmatch '[\s"]') {
        return $Arg
    }
    $escaped = [System.Text.RegularExpressions.Regex]::Replace($Arg, '(\\*)"', '$1$1\"')
    $escaped = [System.Text.RegularExpressions.Regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Format-DisplayCmd {
    param(
        [string]$FilePath,
        [string[]]$Arguments
    )
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add('& ' + (Format-WinArg $FilePath))
    foreach ($a in $Arguments) {
        $parts.Add((Format-WinArg $a))
    }
    return ($parts -join ' ')
}

function Invoke-External {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = "",
        [string]$PrependPath = "",
        [hashtable]$ExtraEnv = @{}
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (($Arguments | ForEach-Object { Format-WinArg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $Utf8NoBom
    $psi.StandardErrorEncoding = $Utf8NoBom
    if ($WorkingDirectory) {
        $psi.WorkingDirectory = $WorkingDirectory
    }
    $psi.EnvironmentVariables["PYTHONUTF8"] = "1"
    $psi.EnvironmentVariables["PYTHONIOENCODING"] = "utf-8"
    $psi.EnvironmentVariables["PYTHONDONTWRITEBYTECODE"] = "1"
    if ($PrependPath) {
        $currentPath = $psi.EnvironmentVariables["PATH"]
        $psi.EnvironmentVariables["PATH"] = "$PrependPath;$currentPath"
    }
    foreach ($k in $ExtraEnv.Keys) {
        $psi.EnvironmentVariables[$k] = [string]$ExtraEnv[$k]
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $stdout = $outTask.GetAwaiter().GetResult()
        $stderr = $errTask.GetAwaiter().GetResult()
        $exitCode = $proc.ExitCode
    } finally {
        $proc.Dispose()
    }

    return [pscustomobject]@{
        Command  = (Format-DisplayCmd -FilePath $FilePath -Arguments $Arguments)
        Stdout   = $stdout.TrimEnd("`r", "`n")
        Stderr   = $stderr.TrimEnd("`r", "`n")
        ExitCode = $exitCode
        Success  = ($exitCode -eq 0)
    }
}

function Format-StepLog {
    param(
        [string]$Title,
        [pscustomobject]$Result,
        [string]$Extra = ""
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("------------------------------------------------------------")
    [void]$sb.AppendLine("[$Title]")
    [void]$sb.AppendLine("Comando: $($Result.Command)")
    if ($Result.Stdout) {
        [void]$sb.AppendLine("STDOUT:")
        [void]$sb.AppendLine($Result.Stdout)
    } else {
        [void]$sb.AppendLine("STDOUT: <vazio>")
    }
    if ($Result.Stderr) {
        [void]$sb.AppendLine("STDERR:")
        [void]$sb.AppendLine($Result.Stderr)
    }
    [void]$sb.AppendLine("Status PowerShell (`$?): $($Result.Success) | Codigo de saida (`$LASTEXITCODE): $($Result.ExitCode)")
    if ($Extra) {
        [void]$sb.AppendLine($Extra)
    }
    return $sb.ToString()
}

function Add-TestSummary {
    param(
        [string]$TestId,
        [bool]$Passed,
        [string]$Details
    )
    $status = if ($Passed) { "AP" } else { "RE" }
    if (-not $Passed) {
        $script:HasFailure = $true
    }
    $script:SummaryRows.Add([pscustomobject]@{
        Teste    = $TestId
        Estado   = $status
        Detalhes = $Details
    })
    Write-Host ("[{0}] {1} - {2}" -f $status, $TestId, $Details)
}

function Get-PemDelimitersOnly {
    param([string]$PemPath)
    $lines = @([System.IO.File]::ReadAllLines($PemPath) | Where-Object { $_.Trim().Length -gt 0 })
    $len = (Get-Item -LiteralPath $PemPath).Length
    return [pscustomobject]@{
        FirstLine = if ($lines.Count -gt 0) { $lines[0].Trim() } else { "" }
        LastLine  = if ($lines.Count -gt 0) { $lines[$lines.Count - 1].Trim() } else { "" }
        LineCount = $lines.Count
        ByteSize  = $len
    }
}

function Register-PrivateKey {
    param([string]$Path)
    if (-not $script:PrivateKeyFiles.Contains($Path)) {
        $script:PrivateKeyFiles.Add($Path)
    }
}

function Get-Sha256Lower {
    param([string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

# ---------------------------------------------------------------------------
# Descoberta automatica de Python real, Git e OpenSSL funcional
# ---------------------------------------------------------------------------
function Test-RealPython {
    param([string]$Candidate)
    if (-not $Candidate -or -not (Test-Path -LiteralPath $Candidate)) {
        return $false
    }
    if ($Candidate -like "*\WindowsApps\*") {
        return $false
    }
    try {
        $r = Invoke-External -FilePath $Candidate -Arguments @("-c", "import sys, venv; print(sys.version.split()[0]); sys.exit(0 if sys.version_info >= (3, 10) else 1)")
        return ($r.ExitCode -eq 0 -and $r.Stdout -match '^3\.\d+\.\d+')
    } catch {
        return $false
    }
}

function Find-RealPython {
    $candidates = New-Object System.Collections.Generic.List[string]

    $wherePy = Invoke-External -FilePath "where.exe" -Arguments @("python")
    if ($wherePy.ExitCode -eq 0 -and $wherePy.Stdout) {
        foreach ($line in ($wherePy.Stdout -split "`r?`n")) {
            $p = $line.Trim()
            if ($p -and $p -notlike "*\WindowsApps\*") {
                $candidates.Add($p)
            }
        }
    }

    $wherePyLauncher = Invoke-External -FilePath "where.exe" -Arguments @("py")
    if ($wherePyLauncher.ExitCode -eq 0) {
        $pyOut = Invoke-External -FilePath "py" -Arguments @("-3", "-c", "import sys; print(sys.executable)")
        if ($pyOut.ExitCode -eq 0 -and $pyOut.Stdout) {
            $candidates.Add($pyOut.Stdout.Trim())
        }
    }

    $whereUv = Invoke-External -FilePath "where.exe" -Arguments @("uv")
    if ($whereUv.ExitCode -eq 0) {
        $uvFind = Invoke-External -FilePath "uv" -Arguments @("python", "find", ">=3.10")
        if ($uvFind.ExitCode -eq 0 -and $uvFind.Stdout) {
            $candidates.Add($uvFind.Stdout.Trim())
        }
    }

    $globPatterns = @(
        (Join-Path $env:APPDATA "uv\python\cpython-3.*\python.exe"),
        (Join-Path $env:USERPROFILE ".local\bin\python3*.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python3*\python.exe"),
        "C:\Python3*\python.exe"
    )
    foreach ($pat in $globPatterns) {
        $found = @(Get-Item -Path $pat -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
        foreach ($item in $found) {
            $candidates.Add($item.FullName)
        }
    }

    $seen = @{}
    foreach ($c in $candidates) {
        if (-not $c -or $seen.ContainsKey($c)) { continue }
        $seen[$c] = $true
        if (Test-RealPython -Candidate $c) {
            return $c
        }
    }
    throw "Nenhum interpretador CPython >= 3.10 real foi encontrado (stub WindowsApps ignorado)."
}

function Find-WorkingOpenSSL {
    $candidates = New-Object System.Collections.Generic.List[string]
    $preferred = @(
        "C:\Program Files\Git\mingw64\bin\openssl.exe",
        "C:\Program Files (x86)\Git\mingw64\bin\openssl.exe"
    )
    foreach ($p in $preferred) {
        if (Test-Path -LiteralPath $p) { $candidates.Add($p) }
    }
    $whereSsl = Invoke-External -FilePath "where.exe" -Arguments @("openssl")
    if ($whereSsl.ExitCode -eq 0 -and $whereSsl.Stdout) {
        $nonMsys = New-Object System.Collections.Generic.List[string]
        $msys = New-Object System.Collections.Generic.List[string]
        foreach ($line in ($whereSsl.Stdout -split "`r?`n")) {
            $p = $line.Trim()
            if (-not $p) { continue }
            if ($p -like "*\Git\usr\bin\*") { $msys.Add($p) } else { $nonMsys.Add($p) }
        }
        foreach ($p in $nonMsys) { $candidates.Add($p) }
        foreach ($p in $msys) { $candidates.Add($p) }
    }

    $seen = @{}
    foreach ($c in $candidates) {
        if (-not $c -or $seen.ContainsKey($c) -or -not (Test-Path -LiteralPath $c)) { continue }
        $seen[$c] = $true
        try {
            $r = Invoke-External -FilePath $c -Arguments @("version")
            if ($r.ExitCode -eq 0 -and $r.Stdout -match "OpenSSL") {
                return [pscustomobject]@{
                    Path    = $c
                    Dir     = (Split-Path -Parent $c)
                    Version = $r.Stdout.Trim()
                }
            }
        } catch {
            continue
        }
    }
    return $null
}

# ---------------------------------------------------------------------------
# Preparacao de diretorios isolados
# ---------------------------------------------------------------------------
Write-Host "========================================================================"
Write-Host "REPRODUCAO AUTOMATIZADA - VALIDACAO CRUZADA (GRUPO 5)"
Write-Host "Diretorio de trabalho: $WorkDir"
Write-Host "========================================================================"

if (Test-Path -LiteralPath $WorkDir) {
    $existingItems = @(Get-ChildItem -LiteralPath $WorkDir -Force)
    if ($existingItems.Count -gt 0) {
        throw "O diretorio WorkDir '$WorkDir' ja existe e nao esta vazio. Informe um caminho novo."
    }
} else {
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
}

$AvaliadoDir   = Join-Path $WorkDir "avaliado"
$TrabalhoSiDir = Join-Path $WorkDir "TrabalhoSI"
$ArtefatosDir  = Join-Path $WorkDir "artefatos"
$CoreDir       = Join-Path $ArtefatosDir "core"
$T08Dir        = Join-Path $ArtefatosDir "t08"
$T08PrinDir    = Join-Path $T08Dir "principal"
$T08InvDir     = Join-Path $T08Dir "inverso"
$RobDir        = Join-Path $ArtefatosDir "robustez"
$EvidDir       = Join-Path $ArtefatosDir "evidencias"
$VenvTsiDir    = Join-Path $ArtefatosDir "venv_trabalhosi"

foreach ($d in @($ArtefatosDir, $CoreDir, $T08Dir, $T08PrinDir, $T08InvDir, $RobDir, $EvidDir)) {
    New-Item -ItemType Directory -Path $d -Force | Out-Null
}

$GitExe = (Get-Command git -ErrorAction Stop).Source
$RealPython = Find-RealPython
$PyVerRes = Invoke-External -FilePath $RealPython -Arguments @("--version")
$GitVerRes = Invoke-External -FilePath $GitExe -Arguments @("--version")
$OpenSslInfo = Find-WorkingOpenSSL
$OpenSslPrependPath = if ($OpenSslInfo) { $OpenSslInfo.Dir } else { "" }

# ---------------------------------------------------------------------------
# 00_ambiente.txt
# ---------------------------------------------------------------------------
$wherePyRaw = Invoke-External -FilePath "where.exe" -Arguments @("python")
$envSb = New-Object System.Text.StringBuilder
[void]$envSb.AppendLine("=== DESCOBERTA DE AMBIENTE (REPRODUCAO AUTOMATIZADA) ===")
[void]$envSb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")
[void]$envSb.AppendLine("WorkDir: $WorkDir")
[void]$envSb.AppendLine("")
[void]$envSb.AppendLine("--- Sistema Operacional ---")
[void]$envSb.AppendLine("OSVersion: $([System.Environment]::OSVersion.VersionString)")
[void]$envSb.AppendLine("64-bit OS: $([System.Environment]::Is64BitOperatingSystem)")
[void]$envSb.AppendLine("")
[void]$envSb.AppendLine("--- PowerShell ---")
[void]$envSb.AppendLine("PSVersion: $($PSVersionTable.PSVersion)")
[void]$envSb.AppendLine("PSEdition: $($PSVersionTable.PSEdition)")
[void]$envSb.AppendLine("")
[void]$envSb.AppendLine("--- Python ---")
[void]$envSb.AppendLine("where.exe python: $($wherePyRaw.Stdout)")
[void]$envSb.AppendLine("Python real selecionado: $RealPython ($($PyVerRes.Stdout))")
[void]$envSb.AppendLine("")
[void]$envSb.AppendLine("--- Git ---")
[void]$envSb.AppendLine("git path: $GitExe")
[void]$envSb.AppendLine("git version: $($GitVerRes.Stdout)")
[void]$envSb.AppendLine("")
[void]$envSb.AppendLine("--- OpenSSL ---")
if ($OpenSslInfo) {
    [void]$envSb.AppendLine("OpenSSL funcional: $($OpenSslInfo.Path)")
    [void]$envSb.AppendLine("Versao: $($OpenSslInfo.Version)")
} else {
    [void]$envSb.AppendLine("OpenSSL funcional: NAO ENCONTRADO (fallback ativo: Python hashlib e cryptography)")
}
Write-Utf8File -Path (Join-Path $EvidDir "00_ambiente.txt") -Content $envSb.ToString()

# ---------------------------------------------------------------------------
# Clones limpos na tag v1.0-entrega
# ---------------------------------------------------------------------------
Write-Host "Clonando repositorios na tag $Tag..."
$cloneAv = Invoke-External -FilePath $GitExe -Arguments @("clone", "--branch", $Tag, "--single-branch", $AvaliadoRepo, $AvaliadoDir)
if ($cloneAv.ExitCode -ne 0) {
    throw "Falha ao clonar repositorio avaliado ($AvaliadoRepo): $($cloneAv.Stderr)"
}
$cloneTsi = Invoke-External -FilePath $GitExe -Arguments @("clone", "--branch", $Tag, "--single-branch", $TrabalhoSiRepo, $TrabalhoSiDir)
if ($cloneTsi.ExitCode -ne 0) {
    throw "Falha ao clonar TrabalhoSI ($TrabalhoSiRepo): $($cloneTsi.Stderr)"
}

$AvaliadoVenvDir = Join-Path $AvaliadoDir ".venv"
$AvaliadoPy      = Join-Path $AvaliadoVenvDir "Scripts\python.exe"
$AvaliadoCli     = Join-Path $AvaliadoDir "src\seguranca.py"
$TsiPy           = Join-Path $VenvTsiDir "Scripts\python.exe"
$TsiCli          = Join-Path $TrabalhoSiDir "seguranca.py"
$DocOrigem       = Join-Path $AvaliadoDir "exemplos\certificado_ficticio.txt"

# ---------------------------------------------------------------------------
# T01 - Instalacao, configuracao do ambiente e execucao inicial
# ---------------------------------------------------------------------------
$t01Sb = New-Object System.Text.StringBuilder
[void]$t01Sb.AppendLine("=== T01 - INSTALACAO, CONFIGURACAO DO AMBIENTE E EXECUCAO INICIAL ===")
[void]$t01Sb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")
[void]$t01Sb.AppendLine("Repositorio: $AvaliadoRepo (tag $Tag)")
[void]$t01Sb.AppendLine("Diretorio local: $AvaliadoDir")
[void]$t01Sb.AppendLine("")

$gitHead = Invoke-External -FilePath $GitExe -Arguments @("rev-parse", "HEAD") -WorkingDirectory $AvaliadoDir
$gitTag  = Invoke-External -FilePath $GitExe -Arguments @("rev-list", "-n", "1", $Tag) -WorkingDirectory $AvaliadoDir
$gitDesc = Invoke-External -FilePath $GitExe -Arguments @("describe", "--tags", "--exact-match") -WorkingDirectory $AvaliadoDir
[void]$t01Sb.Append((Format-StepLog -Title "Git rev-parse HEAD" -Result $gitHead))
[void]$t01Sb.Append((Format-StepLog -Title "Git rev-list $Tag" -Result $gitTag))
[void]$t01Sb.Append((Format-StepLog -Title "Git describe" -Result $gitDesc))

$mkVenv = Invoke-External -FilePath $RealPython -Arguments @("-m", "venv", $AvaliadoVenvDir) -WorkingDirectory $AvaliadoDir
[void]$t01Sb.Append((Format-StepLog -Title "Criacao de .venv (avaliado)" -Result $mkVenv))

$pipInst = Invoke-External -FilePath $AvaliadoPy -Arguments @("-m", "pip", "install", "-r", "requirements.txt") -WorkingDirectory $AvaliadoDir
[void]$t01Sb.Append((Format-StepLog -Title "pip install -r requirements.txt (avaliado)" -Result $pipInst))

$pipShow = Invoke-External -FilePath $AvaliadoPy -Arguments @("-m", "pip", "show", "cryptography", "pytest") -WorkingDirectory $AvaliadoDir
[void]$t01Sb.Append((Format-StepLog -Title "pip show cryptography pytest" -Result $pipShow))

$helpOk = $true
$helpMain = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "--help") -WorkingDirectory $AvaliadoDir
[void]$t01Sb.Append((Format-StepLog -Title "CLI --help" -Result $helpMain))
if ($helpMain.ExitCode -ne 0) { $helpOk = $false }

foreach ($sub in @("keygen", "hash", "check", "sign", "verify")) {
    $h = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, $sub, "--help") -WorkingDirectory $AvaliadoDir
    [void]$t01Sb.Append((Format-StepLog -Title "CLI $sub --help" -Result $h))
    if ($h.ExitCode -ne 0) { $helpOk = $false }
}

$pytestRes = Invoke-External -FilePath $AvaliadoPy -Arguments @("-m", "pytest", "-q") -WorkingDirectory $AvaliadoDir -PrependPath $OpenSslPrependPath
[void]$t01Sb.Append((Format-StepLog -Title "Suite pytest -q" -Result $pytestRes))

Write-Utf8File -Path (Join-Path $EvidDir "T01_instalacao.txt") -Content $t01Sb.ToString()

$t01Pass = ($gitHead.ExitCode -eq 0) -and ($gitHead.Stdout -eq $gitTag.Stdout) -and ($mkVenv.ExitCode -eq 0) -and ($pipInst.ExitCode -eq 0) -and $helpOk -and ($pytestRes.ExitCode -eq 0)
Add-TestSummary -TestId "T01" -Passed $t01Pass -Details ("HEAD=$($gitHead.Stdout.Substring(0,8)) | pip=$($pipInst.ExitCode) | help=$helpOk | pytest=$($pytestRes.ExitCode)")

# ---------------------------------------------------------------------------
# T02 - Calculo de hash SHA-256 (FIPS 180-2 + documento exemplo)
# ---------------------------------------------------------------------------
$AbcPath = Join-Path $CoreDir "abc.txt"
[System.IO.File]::WriteAllBytes($AbcPath, [byte[]](0x61, 0x62, 0x63))
$DocCore = Join-Path $CoreDir "certificado_ficticio.txt"
Copy-Item -LiteralPath $DocOrigem -Destination $DocCore -Force

$ExpectedAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

$t02Sb = New-Object System.Text.StringBuilder
[void]$t02Sb.AppendLine("=== T02 - CALCULO DE HASH SHA-256 (FIPS 180-2 E CONFERENCIA INDEPENDENTE) ===")
[void]$t02Sb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")

$hashAbc = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "hash", $AbcPath)
$psHashAbc = Get-Sha256Lower -Path $AbcPath
$abcMatchFips = ($hashAbc.Stdout -ceq $ExpectedAbc) -and ($psHashAbc -ceq $ExpectedAbc)
[void]$t02Sb.Append((Format-StepLog -Title "hash abc.txt (3 bytes 61-62-63)" -Result $hashAbc -Extra "Get-FileHash(lower): $psHashAbc | Coincide FIPS 180-2: $abcMatchFips"))

$opensslAbcOk = $true
if ($OpenSslInfo) {
    $sslAbc = Invoke-External -FilePath $OpenSslInfo.Path -Arguments @("dgst", "-sha256", $AbcPath)
    $opensslAbcOk = ($sslAbc.ExitCode -eq 0) -and ($sslAbc.Stdout -match $ExpectedAbc)
    [void]$t02Sb.Append((Format-StepLog -Title "OpenSSL dgst -sha256 abc.txt" -Result $sslAbc -Extra "Coincide: $opensslAbcOk"))
} else {
    $pyHashAbc = Invoke-External -FilePath $RealPython -Arguments @("-c", "import hashlib, sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())", $AbcPath)
    $opensslAbcOk = ($pyHashAbc.ExitCode -eq 0) -and ($pyHashAbc.Stdout -ceq $ExpectedAbc)
    [void]$t02Sb.Append((Format-StepLog -Title "Fallback Python hashlib SHA-256 abc.txt" -Result $pyHashAbc -Extra "Coincide: $opensslAbcOk"))
}

$hashDoc = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "hash", $DocCore)
$DocHashRef = $hashDoc.Stdout.Trim()
$psHashDoc = Get-Sha256Lower -Path $DocCore
$docMatchPs = ($DocHashRef -match '^[0-9a-f]{64}$') -and ($DocHashRef -ceq $psHashDoc)
[void]$t02Sb.Append((Format-StepLog -Title "hash certificado_ficticio.txt" -Result $hashDoc -Extra "Get-FileHash(lower): $psHashDoc | Coincide: $docMatchPs"))

$opensslDocOk = $true
if ($OpenSslInfo) {
    $sslDoc = Invoke-External -FilePath $OpenSslInfo.Path -Arguments @("dgst", "-sha256", $DocCore)
    $opensslDocOk = ($sslDoc.ExitCode -eq 0) -and ($sslDoc.Stdout -match [regex]::Escape($DocHashRef))
    [void]$t02Sb.Append((Format-StepLog -Title "OpenSSL dgst -sha256 certificado_ficticio.txt" -Result $sslDoc -Extra "Coincide: $opensslDocOk"))
} else {
    $pyHashDoc = Invoke-External -FilePath $RealPython -Arguments @("-c", "import hashlib, sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())", $DocCore)
    $opensslDocOk = ($pyHashDoc.ExitCode -eq 0) -and ($pyHashDoc.Stdout -ceq $DocHashRef)
    [void]$t02Sb.Append((Format-StepLog -Title "Fallback Python hashlib SHA-256 certificado_ficticio.txt" -Result $pyHashDoc -Extra "Coincide: $opensslDocOk"))
}

Write-Utf8File -Path (Join-Path $EvidDir "T02_sha256.txt") -Content $t02Sb.ToString()

$t02Pass = ($hashAbc.ExitCode -eq 0) -and $abcMatchFips -and $opensslAbcOk -and ($hashDoc.ExitCode -eq 0) -and $docMatchPs -and $opensslDocOk
Add-TestSummary -TestId "T02" -Passed $t02Pass -Details ("abc=$abcMatchFips | doc=$docMatchPs | conf_indep=$($opensslAbcOk -and $opensslDocOk)")

# ---------------------------------------------------------------------------
# T03 - Verificacao de integridade (check)
# ---------------------------------------------------------------------------
$DocAltT03 = Join-Path $CoreDir "certificado_alterado_t03.txt"
$bytesT03 = [System.IO.File]::ReadAllBytes($DocCore)
$b0Orig = $bytesT03[0]
$bytesT03[0] = $bytesT03[0] -bxor 1
$b0Alt = $bytesT03[0]
[System.IO.File]::WriteAllBytes($DocAltT03, $bytesT03)

$t03Sb = New-Object System.Text.StringBuilder
[void]$t03Sb.AppendLine("=== T03 - VERIFICACAO DE INTEGRIDADE (CHECK) ===")
[void]$t03Sb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")
[void]$t03Sb.AppendLine(("Alteracao controlada: byte[0] 0x{0:X2} -> 0x{1:X2}" -f $b0Orig, $b0Alt))

$chkOrig = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "check", $DocCore, $DocHashRef)
[void]$t03Sb.Append((Format-StepLog -Title "Subteste 3.1: check original (esperado 0)" -Result $chkOrig))

$chkAlt = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "check", $DocAltT03, $DocHashRef)
[void]$t03Sb.Append((Format-StepLog -Title "Subteste 3.2: check alterado (esperado 1)" -Result $chkAlt))

Write-Utf8File -Path (Join-Path $EvidDir "T03_check_integridade.txt") -Content $t03Sb.ToString()

$t03Pass = ($chkOrig.ExitCode -eq 0) -and ($chkAlt.ExitCode -eq 1)
Add-TestSummary -TestId "T03" -Passed $t03Pass -Details ("original=$($chkOrig.ExitCode) | alterado=$($chkAlt.ExitCode)")

# ---------------------------------------------------------------------------
# T04 - Geracao de par de chaves Ed25519 (keygen)
# ---------------------------------------------------------------------------
$PrivT04 = Join-Path $CoreDir "chave_privada_t04.pem"
$PubT04  = Join-Path $CoreDir "chave_publica_t04.pem"

$t04Sb = New-Object System.Text.StringBuilder
[void]$t04Sb.AppendLine("=== T04 - GERACAO DE PAR DE CHAVES ED25519 (KEYGEN) ===")
[void]$t04Sb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")

$kgT04 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "keygen", $PrivT04, $PubT04)
Register-PrivateKey -Path $PrivT04
[void]$t04Sb.Append((Format-StepLog -Title "keygen T04" -Result $kgT04))

$privDelim = Get-PemDelimitersOnly -PemPath $PrivT04
$pubContent = ([System.IO.File]::ReadAllText($PubT04, $Utf8NoBom)).Trim()
$privDelimOk = ($privDelim.FirstLine -eq "-----BEGIN PRIVATE KEY-----") -and ($privDelim.LastLine -eq "-----END PRIVATE KEY-----")
$pubDelimOk  = $pubContent.StartsWith("-----BEGIN PUBLIC KEY-----") -and $pubContent.EndsWith("-----END PUBLIC KEY-----")

[void]$t04Sb.AppendLine("--- Inspecao segura da chave privada (APENAS delimitadores PEM) ---")
[void]$t04Sb.AppendLine("Tamanho: $($privDelim.ByteSize) bytes | Linhas nao-vazias: $($privDelim.LineCount)")
[void]$t04Sb.AppendLine("Primeira linha: $($privDelim.FirstLine)")
[void]$t04Sb.AppendLine("Ultima linha  : $($privDelim.LastLine)")
[void]$t04Sb.AppendLine("")
[void]$t04Sb.AppendLine("--- Chave publica (PEM SPKI) ---")
[void]$t04Sb.AppendLine($pubContent)

$pyKeyCheckCode = @"
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
priv_data = open(sys.argv[1], 'rb').read()
pub_data = open(sys.argv[2], 'rb').read()
priv = serialization.load_pem_private_key(priv_data, password=None)
pub = serialization.load_pem_public_key(pub_data)
assert isinstance(priv, Ed25519PrivateKey)
assert isinstance(pub, Ed25519PublicKey)
derived = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
assert derived.strip() == pub_data.strip()
print('CRYPTOGRAPHY_KEYPAIR_OK')
"@
$pyKeyCheck = Invoke-External -FilePath $AvaliadoPy -Arguments @("-c", $pyKeyCheckCode, $PrivT04, $PubT04)
[void]$t04Sb.Append((Format-StepLog -Title "Validacao PKCS#8/SPKI via Python cryptography (sem expor privada)" -Result $pyKeyCheck))

$sslKeyOk = $true
if ($OpenSslInfo) {
    $sslPubOut = Invoke-External -FilePath $OpenSslInfo.Path -Arguments @("pkey", "-in", $PrivT04, "-pubout")
    $sslAsn1   = Invoke-External -FilePath $OpenSslInfo.Path -Arguments @("asn1parse", "-in", $PubT04)
    $sslPubTxt = Invoke-External -FilePath $OpenSslInfo.Path -Arguments @("pkey", "-pubin", "-in", $PubT04, "-text", "-noout")
    $sslPubNorm = ($sslPubOut.Stdout.Trim() -replace "`r`n", "`n")
    $pubNorm    = ($pubContent -replace "`r`n", "`n")
    $derivedMatch = ($sslPubOut.ExitCode -eq 0) -and ($sslPubNorm -eq $pubNorm)
    $asn1Ok = ($sslAsn1.ExitCode -eq 0) -and ($sslAsn1.Stdout -match "ED25519")
    $sslKeyOk = $derivedMatch -and $asn1Ok -and ($sslPubTxt.ExitCode -eq 0)
    [void]$t04Sb.Append((Format-StepLog -Title "OpenSSL pkey -pubout" -Result $sslPubOut -Extra "Publica derivada identica: $derivedMatch"))
    [void]$t04Sb.Append((Format-StepLog -Title "OpenSSL asn1parse publica" -Result $sslAsn1 -Extra "OID ED25519 presente: $asn1Ok"))
    [void]$t04Sb.Append((Format-StepLog -Title "OpenSSL pkey -pubin -text -noout" -Result $sslPubTxt))
} else {
    [void]$t04Sb.AppendLine("Nota: OpenSSL indisponivel; validacao PKCS#8/SPKI confirmada via Python cryptography.")
}

Write-Utf8File -Path (Join-Path $EvidDir "T04_keygen.txt") -Content $t04Sb.ToString()

$t04Pass = ($kgT04.ExitCode -eq 0) -and $privDelimOk -and $pubDelimOk -and ($pyKeyCheck.ExitCode -eq 0) -and $sslKeyOk
Add-TestSummary -TestId "T04" -Passed $t04Pass -Details ("keygen=$($kgT04.ExitCode) | pem_ok=$($privDelimOk -and $pubDelimOk) | indep_ok=$sslKeyOk")

# ---------------------------------------------------------------------------
# T05 - Assinatura e verificacao (sign + verify)
# ---------------------------------------------------------------------------
$SigT05 = Join-Path $CoreDir "certificado_t05.sig"
$t05Sb = New-Object System.Text.StringBuilder
[void]$t05Sb.AppendLine("=== T05 - ASSINATURA E VERIFICACAO DE DOCUMENTO ORIGINAL (SIGN + VERIFY) ===")
[void]$t05Sb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")

$signT05 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "sign", $DocCore, $PrivT04, $SigT05)
$sigLenT05 = if (Test-Path -LiteralPath $SigT05) { (Get-Item -LiteralPath $SigT05).Length } else { -1 }
[void]$t05Sb.Append((Format-StepLog -Title "Subteste 5.1: sign" -Result $signT05 -Extra "Tamanho assinatura: $sigLenT05 bytes (esperado: 64)"))

$verT05 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "verify", $DocCore, $PubT04, $SigT05)
[void]$t05Sb.Append((Format-StepLog -Title "Subteste 5.2: verify (avaliada)" -Result $verT05))

$indepVerOk = $false
if ($OpenSslInfo) {
    $sslVer = Invoke-External -FilePath $OpenSslInfo.Path -Arguments @("pkeyutl", "-verify", "-pubin", "-inkey", $PubT04, "-rawin", "-in", $DocCore, "-sigfile", $SigT05)
    $indepVerOk = ($sslVer.ExitCode -eq 0)
    [void]$t05Sb.Append((Format-StepLog -Title "Conferencia independente OpenSSL pkeyutl -verify -rawin" -Result $sslVer))
} else {
    $pyVerCode = "import sys; from cryptography.hazmat.primitives import serialization; pub=serialization.load_pem_public_key(open(sys.argv[1],'rb').read()); pub.verify(open(sys.argv[2],'rb').read(), open(sys.argv[3],'rb').read()); print('CRYPTOGRAPHY_VERIFY_OK')"
    $pyVer = Invoke-External -FilePath $AvaliadoPy -Arguments @("-c", $pyVerCode, $PubT04, $SigT05, $DocCore)
    $indepVerOk = ($pyVer.ExitCode -eq 0)
    [void]$t05Sb.Append((Format-StepLog -Title "Fallback conferencia independente Python cryptography" -Result $pyVer))
}

Write-Utf8File -Path (Join-Path $EvidDir "T05_sign_verify.txt") -Content $t05Sb.ToString()

$t05Pass = ($signT05.ExitCode -eq 0) -and ($sigLenT05 -eq 64) -and ($verT05.ExitCode -eq 0) -and $indepVerOk
Add-TestSummary -TestId "T05" -Passed $t05Pass -Details ("sign=$($signT05.ExitCode) | sig_bytes=$sigLenT05 | verify=$($verT05.ExitCode) | indep=$indepVerOk")

# ---------------------------------------------------------------------------
# T06 - Verificacao com documento adulterado
# ---------------------------------------------------------------------------
$DocAltT06 = Join-Path $CoreDir "certificado_adulterado_t06.txt"
$bytesT06 = [System.IO.File]::ReadAllBytes($DocCore)
$idxT06 = [Math]::Max(0, $bytesT06.Length - 2)
$bOrigT06 = $bytesT06[$idxT06]
$bytesT06[$idxT06] = $bytesT06[$idxT06] -bxor 1
$bAltT06 = $bytesT06[$idxT06]
[System.IO.File]::WriteAllBytes($DocAltT06, $bytesT06)

$t06Sb = New-Object System.Text.StringBuilder
[void]$t06Sb.AppendLine("=== T06 - VERIFICACAO COM DOCUMENTO ADULTERADO ===")
[void]$t06Sb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")
[void]$t06Sb.AppendLine(("Alteracao controlada: byte[$idxT06] 0x{0:X2} -> 0x{1:X2}" -f $bOrigT06, $bAltT06))

$verT06 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "verify", $DocAltT06, $PubT04, $SigT05)
[void]$t06Sb.Append((Format-StepLog -Title "verify documento adulterado (esperado 1)" -Result $verT06))

Write-Utf8File -Path (Join-Path $EvidDir "T06_documento_adulterado.txt") -Content $t06Sb.ToString()

$t06Pass = ($verT06.ExitCode -eq 1)
Add-TestSummary -TestId "T06" -Passed $t06Pass -Details ("verify_adulterado=$($verT06.ExitCode)")

# ---------------------------------------------------------------------------
# T07 - Verificacao com chave publica incorreta
# ---------------------------------------------------------------------------
$PrivT07 = Join-Path $CoreDir "chave_privada_t07.pem"
$PubT07  = Join-Path $CoreDir "chave_publica_t07.pem"

$t07Sb = New-Object System.Text.StringBuilder
[void]$t07Sb.AppendLine("=== T07 - VERIFICACAO COM CHAVE PUBLICA INCORRETA ===")
[void]$t07Sb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")

$kgT07 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "keygen", $PrivT07, $PubT07)
Register-PrivateKey -Path $PrivT07
$pubsDistinct = ([System.IO.File]::ReadAllText($PubT04, $Utf8NoBom) -ne [System.IO.File]::ReadAllText($PubT07, $Utf8NoBom))
[void]$t07Sb.Append((Format-StepLog -Title "Etapa 1: keygen segundo par" -Result $kgT07 -Extra "Chaves publicas distintas: $pubsDistinct"))

$verT07 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "verify", $DocCore, $PubT07, $SigT05)
[void]$t07Sb.Append((Format-StepLog -Title "Etapa 2: verify com chave incorreta (esperado 1)" -Result $verT07))

Write-Utf8File -Path (Join-Path $EvidDir "T07_chave_incorreta.txt") -Content $t07Sb.ToString()

$t07Pass = ($kgT07.ExitCode -eq 0) -and $pubsDistinct -and ($verT07.ExitCode -eq 1)
Add-TestSummary -TestId "T07" -Passed $t07Pass -Details ("keygen=$($kgT07.ExitCode) | pubs_distintas=$pubsDistinct | verify=$($verT07.ExitCode)")

# ---------------------------------------------------------------------------
# T08 - Interoperabilidade bidirecional (TrabalhoSI <-> Avaliada)
# ---------------------------------------------------------------------------
$t08Sb = New-Object System.Text.StringBuilder
[void]$t08Sb.AppendLine("=== T08 - INTEROPERABILIDADE BIDIRECIONAL (Ed25519 / RFC 8032) ===")
[void]$t08Sb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")

$mkVenvTsi = Invoke-External -FilePath $RealPython -Arguments @("-m", "venv", $VenvTsiDir)
$pipTsi    = Invoke-External -FilePath $TsiPy -Arguments @("-m", "pip", "install", "-r", (Join-Path $TrabalhoSiDir "requirements.txt"))
[void]$t08Sb.Append((Format-StepLog -Title "Setup venv isolado TrabalhoSI" -Result $mkVenvTsi))
[void]$t08Sb.Append((Format-StepLog -Title "pip install -r requirements.txt (TrabalhoSI)" -Result $pipTsi))

$DocT08    = Join-Path $T08Dir "certificado_ficticio.txt"
$DocT08Alt = Join-Path $T08PrinDir "certificado_adulterado.txt"
Copy-Item -LiteralPath $DocOrigem -Destination $DocT08 -Force
$bT08 = [System.IO.File]::ReadAllBytes($DocT08)
$bT08[0] = $bT08[0] -bxor 1
[System.IO.File]::WriteAllBytes($DocT08Alt, $bT08)

$TsiPriv = Join-Path $T08PrinDir "trabalhosi_priv.pem"
$TsiPub  = Join-Path $T08PrinDir "trabalhosi_pub.pem"
$TsiSig  = Join-Path $T08PrinDir "trabalhosi_doc.sig"

$t08_11 = Invoke-External -FilePath $TsiPy -Arguments @($TsiCli, "keygen", $TsiPriv, $TsiPub) -WorkingDirectory $TrabalhoSiDir
Register-PrivateKey -Path $TsiPriv
$t08_12 = Invoke-External -FilePath $TsiPy -Arguments @($TsiCli, "sign", $DocT08, $TsiPriv, $TsiSig) -WorkingDirectory $TrabalhoSiDir
$tsiSigLen = if (Test-Path -LiteralPath $TsiSig) { (Get-Item -LiteralPath $TsiSig).Length } else { -1 }
$tsiPrivDel = Get-PemDelimitersOnly -PemPath $TsiPriv
$t08_14 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "verify", $DocT08, $TsiPub, $TsiSig) -WorkingDirectory $AvaliadoDir
$t08_22 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "verify", $DocT08Alt, $TsiPub, $TsiSig) -WorkingDirectory $AvaliadoDir

[void]$t08Sb.Append((Format-StepLog -Title "1.1 TrabalhoSI keygen" -Result $t08_11 -Extra "Delimitadores privada: $($tsiPrivDel.FirstLine) / $($tsiPrivDel.LastLine)"))
[void]$t08Sb.Append((Format-StepLog -Title "1.2 TrabalhoSI sign" -Result $t08_12 -Extra "Tamanho assinatura: $tsiSigLen bytes"))
[void]$t08Sb.Append((Format-StepLog -Title "1.4 Avaliada verify assinatura do TrabalhoSI (esperado 0)" -Result $t08_14))
[void]$t08Sb.Append((Format-StepLog -Title "2.2 Controle negativo: Avaliada verify adulterado (esperado 1)" -Result $t08_22))

$AvPriv = Join-Path $T08InvDir "avaliado_priv.pem"
$AvPub  = Join-Path $T08InvDir "avaliado_pub.pem"
$AvSig  = Join-Path $T08InvDir "avaliado_doc.sig"

$t08_31 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "keygen", $AvPriv, $AvPub) -WorkingDirectory $AvaliadoDir
Register-PrivateKey -Path $AvPriv
$t08_32 = Invoke-External -FilePath $AvaliadoPy -Arguments @($AvaliadoCli, "sign", $DocT08, $AvPriv, $AvSig) -WorkingDirectory $AvaliadoDir
$avSigLen = if (Test-Path -LiteralPath $AvSig) { (Get-Item -LiteralPath $AvSig).Length } else { -1 }
$avPrivDel = Get-PemDelimitersOnly -PemPath $AvPriv
$t08_34 = Invoke-External -FilePath $TsiPy -Arguments @($TsiCli, "verify", $DocT08, $AvPub, $AvSig) -WorkingDirectory $TrabalhoSiDir
$t08_35 = Invoke-External -FilePath $TsiPy -Arguments @($TsiCli, "verify", $DocT08Alt, $AvPub, $AvSig) -WorkingDirectory $TrabalhoSiDir

[void]$t08Sb.Append((Format-StepLog -Title "3.1 Avaliada keygen" -Result $t08_31 -Extra "Delimitadores privada: $($avPrivDel.FirstLine) / $($avPrivDel.LastLine)"))
[void]$t08Sb.Append((Format-StepLog -Title "3.2 Avaliada sign" -Result $t08_32 -Extra "Tamanho assinatura: $avSigLen bytes"))
[void]$t08Sb.Append((Format-StepLog -Title "3.4 TrabalhoSI verify assinatura da Avaliada (esperado 0)" -Result $t08_34))
[void]$t08Sb.Append((Format-StepLog -Title "3.5 Controle negativo inverso: TrabalhoSI verify adulterado (esperado 1)" -Result $t08_35))

Write-Utf8File -Path (Join-Path $EvidDir "T08_interoperabilidade.txt") -Content $t08Sb.ToString()

$t08Pass = ($mkVenvTsi.ExitCode -eq 0) -and ($pipTsi.ExitCode -eq 0) -and
           ($t08_11.ExitCode -eq 0) -and ($t08_12.ExitCode -eq 0) -and ($tsiSigLen -eq 64) -and
           ($t08_14.ExitCode -eq 0) -and ($t08_22.ExitCode -eq 1) -and
           ($t08_31.ExitCode -eq 0) -and ($t08_32.ExitCode -eq 0) -and ($avSigLen -eq 64) -and
           ($t08_34.ExitCode -eq 0) -and ($t08_35.ExitCode -eq 1)
Add-TestSummary -TestId "T08" -Passed $t08Pass -Details ("principal=$($t08_14.ExitCode)/neg=$($t08_22.ExitCode) | inverso=$($t08_34.ExitCode)/neg=$($t08_35.ExitCode)")

# ---------------------------------------------------------------------------
# Testes complementares de robustez (8 cenarios fora da matriz obrigatoria)
# ---------------------------------------------------------------------------
$robSb = New-Object System.Text.StringBuilder
[void]$robSb.AppendLine("=== TESTES COMPLEMENTARES DE ROBUSTEZ (8 CENARIOS FORA DA MATRIZ T01-T08) ===")
[void]$robSb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")

$robDoc = Join-Path $RobDir "certificado_ficticio.txt"
Copy-Item -LiteralPath $DocOrigem -Destination $robDoc -Force
$robPriv = Join-Path $RobDir "priv_ed25519.pem"
$robPub  = Join-Path $RobDir "pub_ed25519.pem"
$robSig  = Join-Path $RobDir "assinatura_valida.sig"
$robDirTeste = Join-Path $RobDir "dir_teste"
New-Item -ItemType Directory -Path $robDirTeste -Force | Out-Null

$robTotal = 0
$robOkCount = 0

function Invoke-RobCase {
    param(
        [string]$Id,
        [string[]]$CliArgs,
        [int]$ExpectedExit
    )
    $script:robTotal++
    $r = Invoke-External -FilePath $AvaliadoPy -Arguments (@($AvaliadoCli) + $CliArgs)
    $ok = ($r.ExitCode -eq $ExpectedExit)
    if ($ok) { $script:robOkCount++ }
    [void]$robSb.Append((Format-StepLog -Title "$Id (esperado=$ExpectedExit, match=$ok)" -Result $r))
    return $r
}

# Preparacao
$null = Invoke-RobCase -Id "PREP-1 keygen base" -CliArgs @("keygen", $robPriv, $robPub) -ExpectedExit 0
Register-PrivateKey -Path $robPriv
$prepHashRes = Invoke-RobCase -Id "PREP-2 hash base" -CliArgs @("hash", $robDoc) -ExpectedExit 0
$robHashLower = $prepHashRes.Stdout.Trim()
$robHashUpper = $robHashLower.ToUpperInvariant()
if ($robHashUpper.Length -eq 64) {
    $lastChar = if ($robHashUpper.EndsWith("0")) { "1" } else { "0" }
    $robHashUpperDiff = $robHashUpper.Substring(0, 63) + $lastChar
} else {
    $robHashUpperDiff = "0" * 64
}
$null = Invoke-RobCase -Id "PREP-3 sign base" -CliArgs @("sign", $robDoc, $robPriv, $robSig) -ExpectedExit 0
$null = Invoke-RobCase -Id "PREP-4 verify base" -CliArgs @("verify", $robDoc, $robPub, $robSig) -ExpectedExit 0

# Cenario 1: Arquivo inexistente (7 subcasos)
$naoExisteDoc = Join-Path $RobDir "nao_existe.txt"
$naoExistePriv = Join-Path $RobDir "priv_inexistente.pem"
$naoExistePub  = Join-Path $RobDir "pub_inexistente.pem"
$naoExisteSig  = Join-Path $RobDir "sig_inexistente.sig"
$null = Invoke-RobCase -Id "R1.1 hash doc inexistente" -CliArgs @("hash", $naoExisteDoc) -ExpectedExit 2
$null = Invoke-RobCase -Id "R1.2 check doc inexistente" -CliArgs @("check", $naoExisteDoc, $robHashLower) -ExpectedExit 2
$null = Invoke-RobCase -Id "R1.3 sign doc inexistente" -CliArgs @("sign", $naoExisteDoc, $robPriv, (Join-Path $RobDir "out_1_3.sig")) -ExpectedExit 2
$null = Invoke-RobCase -Id "R1.4 sign chave inexistente" -CliArgs @("sign", $robDoc, $naoExistePriv, (Join-Path $RobDir "out_1_4.sig")) -ExpectedExit 2
$null = Invoke-RobCase -Id "R1.5 verify doc inexistente" -CliArgs @("verify", $naoExisteDoc, $robPub, $robSig) -ExpectedExit 2
$null = Invoke-RobCase -Id "R1.6 verify chave inexistente" -CliArgs @("verify", $robDoc, $naoExistePub, $robSig) -ExpectedExit 2
$null = Invoke-RobCase -Id "R1.7 verify sig inexistente" -CliArgs @("verify", $robDoc, $robPub, $naoExisteSig) -ExpectedExit 2

# Cenario 2: Diretorio no lugar de arquivo (8 subcasos)
$null = Invoke-RobCase -Id "R2.1 hash diretorio" -CliArgs @("hash", $robDirTeste) -ExpectedExit 2
$null = Invoke-RobCase -Id "R2.2 check diretorio" -CliArgs @("check", $robDirTeste, $robHashLower) -ExpectedExit 2
$null = Invoke-RobCase -Id "R2.3 sign doc diretorio" -CliArgs @("sign", $robDirTeste, $robPriv, (Join-Path $RobDir "out_2_3.sig")) -ExpectedExit 2
$null = Invoke-RobCase -Id "R2.4 sign chave diretorio" -CliArgs @("sign", $robDoc, $robDirTeste, (Join-Path $RobDir "out_2_4.sig")) -ExpectedExit 2
$null = Invoke-RobCase -Id "R2.5 sign saida diretorio --force" -CliArgs @("sign", $robDoc, $robPriv, $robDirTeste, "--force") -ExpectedExit 2
$null = Invoke-RobCase -Id "R2.6 verify doc diretorio" -CliArgs @("verify", $robDirTeste, $robPub, $robSig) -ExpectedExit 2
$null = Invoke-RobCase -Id "R2.7 verify chave diretorio" -CliArgs @("verify", $robDoc, $robDirTeste, $robSig) -ExpectedExit 2
$null = Invoke-RobCase -Id "R2.8 verify sig diretorio" -CliArgs @("verify", $robDoc, $robPub, $robDirTeste) -ExpectedExit 2

# Cenario 3: Hash malformado / maiusculas (4 subcasos)
$null = Invoke-RobCase -Id "R3.1 check hash curto" -CliArgs @("check", $robDoc, "abc123") -ExpectedExit 2
$null = Invoke-RobCase -Id "R3.2 check 64 nao-hex" -CliArgs @("check", $robDoc, ("z" * 64)) -ExpectedExit 2
$null = Invoke-RobCase -Id "R3.3 check maiusculas valido" -CliArgs @("check", $robDoc, $robHashUpper) -ExpectedExit 0
$null = Invoke-RobCase -Id "R3.4 check maiusculas divergente" -CliArgs @("check", $robDoc, $robHashUpperDiff) -ExpectedExit 1

# Cenario 4: Assinatura 63 bytes e 0 bytes (2 subcasos)
$sig63 = Join-Path $RobDir "assinatura_63b.sig"
$sig0  = Join-Path $RobDir "assinatura_0b.sig"
$sigBytes = [System.IO.File]::ReadAllBytes($robSig)
[System.IO.File]::WriteAllBytes($sig63, $sigBytes[0..62])
[System.IO.File]::WriteAllBytes($sig0, [byte[]]@())
$null = Invoke-RobCase -Id "R4.1 verify assinatura 63 bytes" -CliArgs @("verify", $robDoc, $robPub, $sig63) -ExpectedExit 2
$null = Invoke-RobCase -Id "R4.2 verify assinatura 0 bytes" -CliArgs @("verify", $robDoc, $robPub, $sig0) -ExpectedExit 2

# Cenario 5: Chaves trocadas (2 subcasos)
$null = Invoke-RobCase -Id "R5.1 sign com chave publica" -CliArgs @("sign", $robDoc, $robPub, (Join-Path $RobDir "out_5_1.sig")) -ExpectedExit 2
$null = Invoke-RobCase -Id "R5.2 verify com chave privada" -CliArgs @("verify", $robDoc, $robPriv, $robSig) -ExpectedExit 2

# Cenario 6: Chave RSA 2048 bits (2 subcasos)
$rsaPriv = Join-Path $RobDir "rsa_priv.pem"
$rsaPub  = Join-Path $RobDir "rsa_pub.pem"
if ($OpenSslInfo) {
    $genRsa1 = Invoke-External -FilePath $OpenSslInfo.Path -Arguments @("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", $rsaPriv)
    $genRsa2 = Invoke-External -FilePath $OpenSslInfo.Path -Arguments @("pkey", "-in", $rsaPriv, "-pubout", "-out", $rsaPub)
    if ($genRsa1.ExitCode -ne 0 -or $genRsa2.ExitCode -ne 0) {
        throw "Falha ao gerar par RSA 2048 via OpenSSL."
    }
} else {
    $rsaPyCode = @"
import sys
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
open(sys.argv[1],'wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
open(sys.argv[2],'wb').write(k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
"@
    $genRsaPy = Invoke-External -FilePath $AvaliadoPy -Arguments @("-c", $rsaPyCode, $rsaPriv, $rsaPub)
    if ($genRsaPy.ExitCode -ne 0) {
        throw "Falha ao gerar par RSA 2048 via cryptography."
    }
}
Register-PrivateKey -Path $rsaPriv
$null = Invoke-RobCase -Id "R6.1 sign com chave RSA privada" -CliArgs @("sign", $robDoc, $rsaPriv, (Join-Path $RobDir "out_6_1.sig")) -ExpectedExit 2
$null = Invoke-RobCase -Id "R6.2 verify com chave RSA publica" -CliArgs @("verify", $robDoc, $rsaPub, $robSig) -ExpectedExit 2

# Cenario 7: Pasta de destino inexistente (2 subcasos)
$pastaInex = Join-Path $RobDir "nao_existe"
$null = Invoke-RobCase -Id "R7.1 keygen pasta inexistente" -CliArgs @("keygen", (Join-Path $pastaInex "priv.pem"), (Join-Path $pastaInex "pub.pem")) -ExpectedExit 2
$null = Invoke-RobCase -Id "R7.2 sign pasta inexistente" -CliArgs @("sign", $robDoc, $robPriv, (Join-Path $pastaInex "assinatura.sig")) -ExpectedExit 2
$pastaAindaInex = -not (Test-Path -LiteralPath $pastaInex)

# Cenario 8: Sobrescrita sem/com --force (7 subcasos incluindo prep e verify)
$sobPriv = Join-Path $RobDir "sobrescrita_priv.pem"
$sobPub  = Join-Path $RobDir "sobrescrita_pub.pem"
$sobSig  = Join-Path $RobDir "sobrescrita.sig"
$null = Invoke-RobCase -Id "R8.0a prep keygen sobrescrita" -CliArgs @("keygen", $sobPriv, $sobPub) -ExpectedExit 0
Register-PrivateKey -Path $sobPriv
$null = Invoke-RobCase -Id "R8.0b prep sign sobrescrita" -CliArgs @("sign", $robDoc, $sobPriv, $sobSig) -ExpectedExit 0
$pubHBefore = Get-Sha256Lower -Path $sobPub
$sigHBefore = Get-Sha256Lower -Path $sobSig

$null = Invoke-RobCase -Id "R8.1 keygen sem --force" -CliArgs @("keygen", $sobPriv, $sobPub) -ExpectedExit 2
$pubHNoForce = Get-Sha256Lower -Path $sobPub
$null = Invoke-RobCase -Id "R8.2 keygen com --force" -CliArgs @("keygen", $sobPriv, $sobPub, "--force") -ExpectedExit 0
$pubHForce = Get-Sha256Lower -Path $sobPub

$null = Invoke-RobCase -Id "R8.3 sign sem --force" -CliArgs @("sign", $robDoc, $sobPriv, $sobSig) -ExpectedExit 2
$sigHNoForce = Get-Sha256Lower -Path $sobSig
$null = Invoke-RobCase -Id "R8.4 sign com --force" -CliArgs @("sign", $robDoc, $sobPriv, $sobSig, "--force") -ExpectedExit 0
$sigHForce = Get-Sha256Lower -Path $sobSig
$null = Invoke-RobCase -Id "R8.5 verify apos sobrescrita" -CliArgs @("verify", $robDoc, $sobPub, $sobSig) -ExpectedExit 0

$overwriteIntegrityOk = ($pubHBefore -eq $pubHNoForce) -and ($pubHBefore -ne $pubHForce) -and ($sigHBefore -eq $sigHNoForce) -and ($sigHBefore -ne $sigHForce)
[void]$robSb.AppendLine("")
[void]$robSb.AppendLine("Resumo robustez: $robOkCount / $robTotal comandos correspondentes | pasta_nao_criada=$pastaAindaInex | hashes_sobrescrita_ok=$overwriteIntegrityOk")
Write-Utf8File -Path (Join-Path $EvidDir "testes_complementares_robustez.txt") -Content $robSb.ToString()

$robPass = ($robOkCount -eq $robTotal) -and $pastaAindaInex -and $overwriteIntegrityOk
Add-TestSummary -TestId "ROBUSTEZ" -Passed $robPass -Details ("$robOkCount/$robTotal comandos OK | pasta_nao_criada=$pastaAindaInex | sobrescrita_hashes=$overwriteIntegrityOk")

# ---------------------------------------------------------------------------
# 99_git_status_avaliado.txt e auditoria anti-vazamento
# ---------------------------------------------------------------------------
$gitStFull  = Invoke-External -FilePath $GitExe -Arguments @("status") -WorkingDirectory $AvaliadoDir
$gitStShort = Invoke-External -FilePath $GitExe -Arguments @("status", "--short", "--branch") -WorkingDirectory $AvaliadoDir
$gitStPorc  = Invoke-External -FilePath $GitExe -Arguments @("status", "--porcelain") -WorkingDirectory $AvaliadoDir
$avaliadoClean = ($gitStFull.ExitCode -eq 0) -and ($gitStPorc.ExitCode -eq 0) -and ([string]::IsNullOrWhiteSpace($gitStPorc.Stdout))

$stSb = New-Object System.Text.StringBuilder
[void]$stSb.AppendLine("=== VERIFICACAO DE INTEGRIDADE DO REPOSITORIO AVALIADO (git status) ===")
[void]$stSb.AppendLine("Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')")
[void]$stSb.AppendLine("Diretorio: $AvaliadoDir")
[void]$stSb.Append((Format-StepLog -Title "git status" -Result $gitStFull))
[void]$stSb.Append((Format-StepLog -Title "git status --short --branch" -Result $gitStShort -Extra "Arvore limpa (porcelain vazio): $avaliadoClean"))
Write-Utf8File -Path (Join-Path $EvidDir "99_git_status_avaliado.txt") -Content $stSb.ToString()
Add-TestSummary -TestId "GIT_STATUS" -Passed $avaliadoClean -Details ("avaliado_limpo=$avaliadoClean")

# Auditoria anti-vazamento de chaves privadas nos arquivos .txt gerados
$leakCount = 0
$evidFiles = @(Get-ChildItem -LiteralPath $EvidDir -Filter "*.txt")
foreach ($pkPath in $script:PrivateKeyFiles) {
    if (-not (Test-Path -LiteralPath $pkPath)) { continue }
    $bodyLines = @([System.IO.File]::ReadAllLines($pkPath) | Where-Object {
        $t = $_.Trim()
        $t.Length -gt 0 -and (-not $t.StartsWith("-----BEGIN ")) -and (-not $t.StartsWith("-----END "))
    })
    foreach ($ef in $evidFiles) {
        $text = [System.IO.File]::ReadAllText($ef.FullName, $Utf8NoBom)
        foreach ($secretLine in $bodyLines) {
            if ($text.Contains($secretLine.Trim())) {
                $leakCount++
            }
        }
    }
}
$noLeak = ($leakCount -eq 0)
Add-TestSummary -TestId "ANTI_VAZAMENTO" -Passed $noLeak -Details ("ocorrencias_chave_privada_nas_evidencias=$leakCount")

# ---------------------------------------------------------------------------
# Resumo final e codigo de saida
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "========================================================================"
Write-Host "RESUMO FINAL DA REPRODUCAO"
Write-Host "========================================================================"
$script:SummaryRows | Format-Table -AutoSize
Write-Host "Evidencias gravadas em: $EvidDir"

if ($script:HasFailure) {
    Write-Error "Um ou mais testes falharam. Verifique as evidencias em '$EvidDir'."
    exit 1
}

Write-Host "SUCESSO: Todos os testes (T01-T08, 8 cenarios complementares, git status e anti-vazamento) passaram."
exit 0
