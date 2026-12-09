# qsh installer for Windows (qsh, and qshd, which serves the Windows user it runs as):
#   irm https://github.com/VLOD-ZDOV/quic-ssh/releases/latest/download/install.ps1 | iex
# QSH_VERSION=v1.0.2 picks a release (default: the latest), QSH_BIN_DIR the install directory.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {}

    function Normalize-WinPath([string]$p) {
        if ([string]::IsNullOrEmpty($p)) { return $p }
        if ($p -match '^\\\\\?\\UNC\\(.*)$') { return '\\' + $Matches[1].TrimEnd('\') }
        if ($p -match '^\\\\\?\\(.*)$') { return $Matches[1].TrimEnd('\') }
        return $p.TrimEnd('\')
    }

    function Get-Sha256Hex([string]$file) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $fs = [IO.File]::OpenRead($file)
            try {
                $hash = $sha.ComputeHash($fs)
                return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
            } finally {
                $fs.Dispose()
            }
        } finally {
            $sha.Dispose()
        }
    }

    function Expand-Zip([string]$zip, [string]$dest) {
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            [IO.Compression.ZipFile]::ExtractToDirectory($zip, $dest)
        } catch {
            Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force
        }
    }

    $repo = 'VLOD-ZDOV/quic-ssh'
    $name = 'qsh-x86_64-windows'
    $localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
    if (-not $localAppData -and $HOME) { $localAppData = [IO.Path]::Combine($HOME, 'AppData', 'Local') }
    $dir = if ($env:QSH_BIN_DIR) { Normalize-WinPath $env:QSH_BIN_DIR } else { [IO.Path]::Combine($localAppData, 'Programs', 'qsh') }
    $exe = [IO.Path]::Combine($dir, 'qsh.exe')

    if ($env:QSH_VERSION) {
        $tag = $env:QSH_VERSION
        $url = "https://github.com/$repo/releases/download/$tag"
    } else {
        # releases/latest redirects to .../tag/<latest tag>.
        $tag = try {
            $req = [Net.WebRequest]::Create("https://github.com/$repo/releases/latest")
            $req.Method = 'HEAD'
            $resp = $req.GetResponse()
            try { $resp.ResponseUri.Segments[-1].TrimEnd('/') } finally { $resp.Close() }
        } catch { $null }
        $url = "https://github.com/$repo/releases/latest/download"
    }
    if ($tag -and (Test-Path -LiteralPath $exe)) {
        # qsh prints its version on stderr, like ssh -V, which Windows PowerShell turns into errors.
        $psi = New-Object Diagnostics.ProcessStartInfo $exe, '--version'
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $p = [Diagnostics.Process]::Start($psi)
        $out = $p.StandardError.ReadToEnd() + $p.StandardOutput.ReadToEnd()
        $p.WaitForExit()
        $have = if ($out -match 'qsh (\d[\w.-]*)') { $Matches[1] } else { $null }
        if ($have -and "v$have" -eq $tag) {
            Write-Host "qsh $have is up to date"
            return
        }
    }

    $tmp = [IO.Path]::Combine([IO.Path]::GetTempPath(), [IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "Downloading $name.zip"
        $zipPath = [IO.Path]::Combine($tmp, "$name.zip")
        $sumsPath = [IO.Path]::Combine($tmp, 'SHA256SUMS')
        Invoke-WebRequest -Uri "$url/$name.zip" -OutFile $zipPath -UseBasicParsing
        # QSH_SUMS: a SHA256SUMS that `qsh update` has checked the release signature of.
        if ($env:QSH_SUMS) { Copy-Item -LiteralPath (Normalize-WinPath $env:QSH_SUMS) -Destination $sumsPath }
        else { Invoke-WebRequest -Uri "$url/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing }
        $line = Get-Content -LiteralPath $sumsPath | Where-Object { $_ -match "\s\*?$([regex]::Escape($name))\.zip$" } | Select-Object -First 1
        if (-not $line) { throw "$name.zip is not in SHA256SUMS" }
        $want = ($line -split '\s+')[0].ToLowerInvariant()
        if ((Get-Sha256Hex $zipPath) -ne $want) { throw "checksum mismatch for $name.zip" }
        Expand-Zip $zipPath $tmp

        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        # A running qsh.exe (qsh update) cannot be overwritten, but it can be renamed.
        if (Test-Path -LiteralPath "$exe.old") { Remove-Item -LiteralPath "$exe.old" -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $exe) { Rename-Item -LiteralPath $exe -NewName 'qsh.exe.old' }
        Copy-Item -LiteralPath ([IO.Path]::Combine($tmp, $name, 'qsh.exe')) -Destination $exe -Force
        $server = [IO.Path]::Combine($dir, 'qshd.exe')
        $srcServer = [IO.Path]::Combine($tmp, $name, 'qshd.exe')
        if (Test-Path -LiteralPath $srcServer) {
            if (Test-Path -LiteralPath "$server.old") { Remove-Item -LiteralPath "$server.old" -Force -ErrorAction SilentlyContinue }
            if (Test-Path -LiteralPath $server) { Rename-Item -LiteralPath $server -NewName 'qshd.exe.old' }
            Copy-Item -LiteralPath $srcServer -Destination $server -Force
        }
        Write-Host "Installed qsh and qshd to $dir"

        $path = [Environment]::GetEnvironmentVariable('Path', 'User')
        $parts = if ($path) { $path -split ';' | ForEach-Object { $_.TrimEnd('\') } } else { @() }
        if (-not ($parts -contains $dir)) {
            [Environment]::SetEnvironmentVariable('Path', $(if ($path) { "$path;$dir" } else { $dir }), 'User')
            $env:Path = "$env:Path;$dir"
            Write-Host "Added $dir to your PATH; open a new terminal to use it."
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
