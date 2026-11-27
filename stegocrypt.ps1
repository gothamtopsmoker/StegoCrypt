<#
.SYNOPSIS
    Uniwersalny skrypt startowy StegoCrypt dla Windows (PowerShell 5.1+ / pwsh).
.DESCRIPTION
    Bez argumentów uruchamia przyjazny tryb interaktywny (--interactive).
    Z argumentami przekazuje je bezpośrednio do cybersec.py.
#>

$ScriptDir = $PSScriptRoot
$MainScript = Join-Path $ScriptDir "cybersec.py"

if (-not (Test-Path -LiteralPath $MainScript)) {
    Write-Error "[BŁĄD] Nie znaleziono pliku cybersec.py w katalogu: $ScriptDir"
    exit 1
}

try {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [Console]::InputEncoding = $utf8NoBom
    [Console]::OutputEncoding = $utf8NoBom
    $OutputEncoding = $utf8NoBom
} catch {
    # Brak interaktywnego uchwytu konsoli w niektórych potokach — bezpiecznie ignorujemy
}

function Find-StegoPython {
    $candidates = @(
        @{ Exe = "python";  Prefix = @() },
        @{ Exe = "py";      Prefix = @("-3") },
        @{ Exe = "python3"; Prefix = @() }
    )

    foreach ($cand in $candidates) {
        $cmd = Get-Command $cand.Exe -ErrorAction SilentlyContinue
        if ($null -eq $cmd) {
            continue
        }
        try {
            $prefix = $cand.Prefix
            & $cand.Exe @prefix -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" *> $null
            if ($LASTEXITCODE -eq 0) {
                return $cand
            }
        } catch {
            continue
        }
    }
    return $null
}

$py = Find-StegoPython
if ($null -eq $py) {
    Write-Host "[BŁĄD] Wymagany jest Python w wersji 3.10 lub nowszej." -ForegroundColor Red
    Write-Host "Pobierz Pythona ze strony: https://www.python.org/downloads/ (podczas instalacji zaznacz 'Add python.exe to PATH')."
    exit 1
}

$pyExe = $py.Exe
$pyPrefix = $py.Prefix

if ($args.Count -eq 0) {
    & $pyExe @pyPrefix $MainScript --interactive
} else {
    & $pyExe @pyPrefix $MainScript @args
}
exit $LASTEXITCODE
