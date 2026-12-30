$ErrorActionPreference = 'Continue'
$Repo = 'C:\Users\Rahim\Documents\Default Project\layertrace'
$Art = Join-Path $Repo 'artifacts\v0.3.1-similarity-evaluation'
$Corpus = 'D:\v031-corpus'
$Downloads = Join-Path $Corpus 'downloads'
$Extract = Join-Path $Corpus 'extract'
$Samples = Join-Path $Corpus 'samples'
foreach ($d in @($Corpus, $Downloads, $Extract, $Samples)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
$tar = "$env:SystemRoot\System32\tar.exe"
$ar = 'C:\Users\Rahim\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\ar.exe'
$seven = Join-Path $Corpus 'tools\7zr.exe'
$gcc = 'C:\Users\Rahim\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\gcc.exe'
$toolSha = (Get-FileHash $seven -Algorithm SHA256).Hash.ToLower()

$samples = New-Object System.Collections.Generic.List[object]
$seenHashes = @{}

function Get-Split([string]$project) {
    switch ($project) {
        'ripgrep' { return 'development' }
        'hyperfine' { return 'development' }
        'coreutils' { return 'development' }
        'sed' { return 'development' }
        'gzip' { return 'development' }
        'controlled-build' { return 'development' }
        'fd' { return 'calibration' }
        'zoxide' { return 'calibration' }
        'grep' { return 'calibration' }
        'tar' { return 'calibration' }
        'findutils' { return 'calibration' }
        'bash' { return 'calibration' }
        'gawk' { return 'calibration' }
        'bat' { return 'test' }
        'jq' { return 'test' }
        'delta' { return 'test' }
        'binutils' { return 'test' }
        'gcc' { return 'test' }
        'git' { return 'test' }
        default { throw "unknown project $project" }
    }
}

function Invoke-Curl([string]$url, [string]$dest) {
    $parent = Split-Path $dest -Parent
    if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    if (!(Test-Path $dest) -or (Get-Item $dest).Length -eq 0) {
        & curl.exe -sS -L --fail --retry 3 --max-time 600 -o $dest $url
        if ($LASTEXITCODE -ne 0) { throw "curl failed ($LASTEXITCODE) for $url" }
    }
}

function Get-Sha256([string]$path) { (Get-FileHash $path -Algorithm SHA256).Hash.ToLower() }

function Test-Magic([string]$path, [string]$format) {
    $fs = [System.IO.File]::OpenRead($path)
    try {
        $b = New-Object byte[] 4
        $n = $fs.Read($b, 0, 4)
        if ($n -lt 4) { return $false }
        if ($format -eq 'PE') { return ($b[0] -eq 0x4D -and $b[1] -eq 0x5A) }
        if ($format -eq 'ELF') { return ($b[0] -eq 0x7F -and $b[1] -eq 0x45 -and $b[2] -eq 0x4C -and $b[3] -eq 0x46) }
        if ($format -eq 'MACH_O') {
            $hex = ($b | ForEach-Object { $_.ToString('X2') }) -join ''
            return ($hex -in @('CFAABE', 'FEEDFACE', 'CEFAEDFE', 'FEEDFACF', 'CFFAEDFE') -or $hex.StartsWith('CAFE'))
        }
        return $false
    } finally { $fs.Close() }
}

function Copy-Sample([string]$sourcePath, [string]$sampleId, [string]$format, [hashtable]$meta) {
    $ext = switch ($format) { 'PE' { '.exe' } 'ELF' { '.elf' } 'MACH_O' { '.macho' } default { '.bin' } }
    $rel = "samples/$format/$sampleId$ext"
    $dest = Join-Path $Corpus $rel
    New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent) | Out-Null
    Copy-Item $sourcePath $dest -Force
    if (!(Test-Magic $dest $format)) { throw "magic mismatch for $sampleId ($format) from $sourcePath" }
    $sha = Get-Sha256 $dest
    $size = (Get-Item $dest).Length
    if ($seenHashes.ContainsKey($sha)) { throw "duplicate sample hash $sha between $($seenHashes[$sha]) and $sampleId" }
    $seenHashes[$sha] = $sampleId
    $record = [ordered]@{
        sample_id = $sampleId
        split = Get-Split $meta.project
        project = $meta.project
        origin_group = $meta.project
        source_kind = $meta.source_kind
        source_version = $meta.source_version
        format_expected = $format
        architecture_expected = 'x86_64'
        storage_relative_path = $rel
        sha256 = $sha
        size_bytes = $size
        license = $meta.license
        license_url = $meta.license_url
        license_evidence = $meta.license_evidence
        compiler_toolchain = $meta.compiler_toolchain
        build_flags = $meta.build_flags
        provenance_url = $meta.provenance_url
        source_archive_or_package_sha256 = $meta.source_archive_sha256
        original_local_reference = $meta.local_reference
        notes = $meta.notes
    }
    $samples.Add([pscustomobject]$record)
    Write-Output "ADDED $sampleId $format $size $sha"
}

# =====================================================================
# 1. GitHub official release assets (trusted project repositories)
# =====================================================================
$ghProjects = @(
    @{ project = 'ripgrep'; repo = 'BurntSushi/ripgrep'; license = 'Unlicense OR MIT'; license_path = 'UNLICENSE';
       versions = @('16.0.0', '15.1.0'); split_hint = 'x';
       assets = @(
         @{ format='PE'; target='x86_64-pc-windows-gnu'; file='ripgrep-{v}-x86_64-pc-windows-gnu.zip'; bin=@('rg.exe'); compiler='Rust x86_64-pc-windows-gnu release build (project CI; exact compiler version not in asset)' },
         @{ format='ELF'; target='x86_64-unknown-linux-musl'; file='ripgrep-{v}-x86_64-unknown-linux-musl.tar.gz'; bin=@('rg'); compiler='Rust x86_64-unknown-linux-musl release build (project CI; exact compiler version not in asset)' },
         @{ format='MACH_O'; target='x86_64-apple-darwin'; file='ripgrep-{v}-x86_64-apple-darwin.tar.gz'; bin=@('rg'); compiler='Rust x86_64-apple-darwin release build (project CI; exact compiler version not in asset)' }
       ); sidecar=$true }
    @{ project = 'fd'; repo = 'sharkdp/fd'; license = 'Apache-2.0 OR MIT'; license_path = 'LICENSE-APACHE';
       versions = @('v10.5.2', 'v10.5.1');
       assets = @(
         @{ format='PE'; target='x86_64-pc-windows-msvc'; file='fd-{v}-x86_64-pc-windows-msvc.zip'; bin=@('fd.exe'); compiler='Rust x86_64-pc-windows-msvc release build (project CI; exact compiler version not in asset)' },
         @{ format='ELF'; target='x86_64-unknown-linux-musl'; file='fd-{v}-x86_64-unknown-linux-musl.tar.gz'; bin=@('fd'); compiler='Rust x86_64-unknown-linux-musl release build (project CI; exact compiler version not in asset)' },
         @{ format='MACH_O'; target='x86_64-apple-darwin'; file='fd-{v}-x86_64-apple-darwin.tar.gz'; bin=@('fd'); compiler='Rust x86_64-apple-darwin release build (project CI; exact compiler version not in asset)' }
       ) }
    @{ project = 'bat'; repo = 'sharkdp/bat'; license = 'Apache-2.0 OR MIT'; license_path = 'LICENSE-APACHE';
       versions = @('v0.27.0', 'v0.26.1');
       assets = @(
         @{ format='PE'; target='x86_64-pc-windows-msvc'; file='bat-{v}-x86_64-pc-windows-msvc.zip'; bin=@('bat.exe'); compiler='Rust x86_64-pc-windows-msvc release build (project CI; exact compiler version not in asset)' },
         @{ format='ELF'; target='x86_64-unknown-linux-musl'; file='bat-{v}-x86_64-unknown-linux-musl.tar.gz'; bin=@('bat'); compiler='Rust x86_64-unknown-linux-musl release build (project CI; exact compiler version not in asset)' },
         @{ format='MACH_O'; target='x86_64-apple-darwin'; file='bat-{v}-x86_64-apple-darwin.tar.gz'; bin=@('bat'); compiler='Rust x86_64-apple-darwin release build (project CI; exact compiler version not in asset)' }
       ) }
    @{ project = 'delta'; repo = 'dandavison/delta'; license = 'MIT'; license_path = 'LICENSE';
       versions = @('0.25.0', '0.24.0');
       assets = @(
         @{ format='PE'; target='x86_64-pc-windows-msvc'; file='delta-{v}-x86_64-pc-windows-msvc.zip'; bin=@('delta.exe'); compiler='Rust x86_64-pc-windows-msvc release build (project CI; exact compiler version not in asset)' },
         @{ format='ELF'; target='x86_64-unknown-linux-musl'; file='delta-{v}-x86_64-unknown-linux-musl.tar.gz'; bin=@('delta'); compiler='Rust x86_64-unknown-linux-musl release build (project CI; exact compiler version not in asset)' }
       ) }
    @{ project = 'zoxide'; repo = 'ajeetdsouza/zoxide'; license = 'MIT'; license_path = 'LICENSE'; tag_prefix = 'v';
       versions = @('0.11.0', '0.10.0');
       assets = @(
         @{ format='PE'; target='x86_64-pc-windows-msvc'; file='zoxide-{v}-x86_64-pc-windows-msvc.zip'; bin=@('zoxide.exe'); compiler='Rust x86_64-pc-windows-msvc release build (project CI; exact compiler version not in asset)' },
         @{ format='ELF'; target='x86_64-unknown-linux-musl'; file='zoxide-{v}-x86_64-unknown-linux-musl.tar.gz'; bin=@('zoxide'); compiler='Rust x86_64-unknown-linux-musl release build (project CI; exact compiler version not in asset)' },
         @{ format='MACH_O'; target='x86_64-apple-darwin'; file='zoxide-{v}-x86_64-apple-darwin.tar.gz'; bin=@('zoxide'); compiler='Rust x86_64-apple-darwin release build (project CI; exact compiler version not in asset)' }
       ) }
    @{ project = 'hyperfine'; repo = 'sharkdp/hyperfine'; license = 'Apache-2.0 OR MIT'; license_path = 'LICENSE-APACHE';
       versions = @('v2.0.0', 'v1.21.0');
       assets = @(
         @{ format='PE'; target='x86_64-pc-windows-msvc'; file='hyperfine-{v}-x86_64-pc-windows-msvc.zip'; bin=@('hyperfine.exe'); compiler='Rust x86_64-pc-windows-msvc release build (project CI; exact compiler version not in asset)' },
         @{ format='ELF'; target='x86_64-unknown-linux-musl'; file='hyperfine-{v}-x86_64-unknown-linux-musl.tar.gz'; bin=@('hyperfine'); compiler='Rust x86_64-unknown-linux-musl release build (project CI; exact compiler version not in asset)' },
         @{ format='MACH_O'; target='x86_64-apple-darwin'; file='hyperfine-{v}-x86_64-apple-darwin.tar.gz'; bin=@('hyperfine'); compiler='Rust x86_64-apple-darwin release build (project CI; exact compiler version not in asset)' }
       ) }
)

foreach ($proj in $ghProjects) {
    $project = $proj.project
    $tagPrefix = if ($proj.ContainsKey('tag_prefix')) { $proj.tag_prefix } else { '' }
    foreach ($version in $proj.versions) {
        $tagForUrl = "$tagPrefix$version"
        $sidecarText = $null
        foreach ($asset in $proj.assets) {
            $fileName = $asset.file.Replace('{v}', $version)
            $url = "https://github.com/$($proj.repo)/releases/download/$tagForUrl/$fileName"
            $dlDir = Join-Path $Downloads "github\$project\$version"
            $archive = Join-Path $dlDir $fileName
            Invoke-Curl $url $archive
            $archiveSha = Get-Sha256 $archive
            if ($proj.sidecar) {
                $sidePath = Join-Path $dlDir ($fileName + '.sha256')
                Invoke-Curl ($url + '.sha256') $sidePath
                $sidecarText = Get-Content $sidePath -Raw
                $sm = [regex]::Match($sidecarText, '(?i)\b[0-9a-f]{64}\b')
                if (-not $sm.Success) { throw "sidecar hash not found for $fileName" }
                $expected = $sm.Value.ToLower()
                if ($expected -ne $archiveSha) { throw "sidecar mismatch for $fileName expected=$expected actual=$archiveSha" }
            }
            $exDir = Join-Path $Extract "github\$project\$version\$($asset.format)"
            if (Test-Path $exDir) { Remove-Item -Recurse -Force $exDir }
            New-Item -ItemType Directory -Force -Path $exDir | Out-Null
            & $tar -xf $archive -C $exDir 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "tar extraction failed for $archive" }
            $found = $null
            foreach ($bn in $asset.bin) {
                $found = Get-ChildItem $exDir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq $bn } | Select-Object -First 1
                if ($found) { break }
            }
            if (-not $found) { throw "binary not found in $archive" }
            $verSan = $version -replace '[^A-Za-z0-9]+','_'
            $sampleId = "github_${project}_${verSan}_$($asset.format.ToLower())"
            $meta = @{
                project=$project; source_kind='github_official_release_asset'; source_version=$version
                license=$proj.license
                license_url="https://github.com/$($proj.repo)/blob/$tagForUrl/$($proj.license_path)"
                license_evidence="GitHub repository license endpoint / license file $($proj.license_path); release archive verified where sidecar sha256 provided"
                compiler_toolchain=$asset.compiler
                build_flags='published project release build; exact flags not declared in release asset'
                provenance_url=$url
                source_archive_sha256=$archiveSha
                local_reference=$null
                notes="GitHub official release $($proj.repo) $version target $($asset.target); archive sha256=$archiveSha"
            }
            Copy-Sample $found.FullName $sampleId $asset.format $meta
        }
    }
}

# jq (direct executable assets, sha256sum.txt verification)
$jq = @{ project='jq'; repo='jqlang/jq'; license='MIT'; license_path='COPYING'; versions=@('jq-1.8.2','jq-1.7.1') }
foreach ($tag in $jq.versions) {
    $ver = $tag.Substring(3)
    $base = "https://github.com/$($jq.repo)/releases/download/$tag"
    $dlDir = Join-Path $Downloads "github\jq\$ver"
    $shaFile = Join-Path $dlDir 'sha256sum.txt'
    Invoke-Curl "$base/sha256sum.txt" $shaFile
    $shaLines = Get-Content $shaFile
    $assetList = @(
        @{ format='PE'; asset='jq-win64.exe'; compiler='prebuilt jq project release jq-win64.exe (toolchain not declared in release)' },
        @{ format='ELF'; asset='jq-linux-amd64'; compiler='prebuilt jq project release jq-linux-amd64 (toolchain not declared in release)' },
        @{ format='MACH_O'; asset='jq-macos-amd64'; compiler='prebuilt jq project release jq-macos-amd64 (toolchain not declared in release)' }
    )
    foreach ($a in $assetList) {
        $url = "$base/$($a.asset)"
        $destFile = Join-Path $dlDir $a.asset
        Invoke-Curl $url $destFile
        $sha = Get-Sha256 $destFile
        $line = $shaLines | Where-Object { $_ -match [regex]::Escape($a.asset) } | Select-Object -First 1
        if ($line) {
            $expected = ($line.Trim() -split '\s+')[0].ToLower()
            if ($expected -ne $sha) { throw "jq sha mismatch for $($a.asset) expected=$expected actual=$sha" }
        } else { throw "jq sha256sum entry missing for $($a.asset)" }
        $verSan = $ver -replace '[^A-Za-z0-9]+','_'
        $sampleId = "github_jq_${verSan}_$($a.format.ToLower())"
        $meta = @{
            project='jq'; source_kind='github_official_release_asset'; source_version=$ver
            license=$jq.license
            license_url="https://github.com/$($jq.repo)/blob/$tag/$($jq.license_path)"
            license_evidence='jq COPYING license file (MIT) plus repository metadata note; verified via release sha256sum.txt'
            compiler_toolchain=$a.compiler
            build_flags='published project release build; exact flags not declared in release asset'
            provenance_url=$url; source_archive_sha256=$sha; local_reference=$null
            notes="GitHub official release jq $tag asset $($a.asset); sha256 verified against sha256sum.txt"
        }
        Copy-Sample $destFile $sampleId $a.format $meta
    }
}

# =====================================================================
# 2. Debian official packages (bookworm + bullseye) for ELF diversity
# =====================================================================
function Get-DebianPackages([string]$release) {
    $url = "https://deb.debian.org/debian/dists/$release/main/binary-amd64/Packages.gz"
    $gzPath = Join-Path $Downloads "debian\$release-Packages.gz"
    Invoke-Curl $url $gzPath
    $any = [System.IO.File]::ReadAllBytes($gzPath)
    $ms = New-Object System.IO.MemoryStream(,$any)
    $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Decompress)
    $sr = New-Object System.IO.StreamReader($gz)
    $text = $sr.ReadToEnd(); $sr.Close(); $ms.Close()
    $map = @{}
    foreach ($block in ($text -split "`n`n")) {
        $pm = [regex]::Match($block, '(?m)^Package: (.+)$')
        if (-not $pm.Success) { continue }
        $pkg = $pm.Groups[1].Value.Trim()
        $map[$pkg] = [pscustomobject]@{
            package=$pkg
            version=[regex]::Match($block,'(?m)^Version: (.+)$').Groups[1].Value.Trim()
            filename=[regex]::Match($block,'(?m)^Filename: (.+)$').Groups[1].Value.Trim()
            sha256=[regex]::Match($block,'(?m)^SHA256: (.+)$').Groups[1].Value.Trim()
            size=[regex]::Match($block,'(?m)^Size: (.+)$').Groups[1].Value.Trim()
        }
    }
    return [pscustomobject]@{ release=$release; url=$url; sha256=(Get-Sha256 $gzPath); packages=$map }
}

$debIndex = @{
    bookworm = Get-DebianPackages 'bookworm'
    bullseye = Get-DebianPackages 'bullseye'
}
$debSelections = @(
    @{ package='coreutils'; split='development'; releases=@('bookworm','bullseye'); targets=@{ bookworm=@('ls','cat','cp','mv','echo','sort'); bullseye=@('ls','cat') } },
    @{ package='grep'; split='calibration'; releases=@('bookworm','bullseye'); targets=@{ bookworm=@('grep'); bullseye=@('grep') } },
    @{ package='sed'; split='development'; releases=@('bookworm','bullseye'); targets=@{ bookworm=@('sed'); bullseye=@('sed') } },
    @{ package='gzip'; split='development'; releases=@('bookworm','bullseye'); targets=@{ bookworm=@('gzip'); bullseye=@('gzip') } },
    @{ package='tar'; split='calibration'; releases=@('bookworm','bullseye'); targets=@{ bookworm=@('tar'); bullseye=@('tar') } },
    @{ package='findutils'; split='calibration'; releases=@('bookworm'); targets=@{ bookworm=@('find','xargs') } },
    @{ package='binutils-x86-64-linux-gnu'; split='test'; releases=@('bookworm'); targets=@{ bookworm=@('objdump','readelf','nm','strip') } }
)
foreach ($sel in $debSelections) {
    $pkg = $sel.package
    $debProject = if ($pkg -like 'binutils*') { 'binutils' } else { $pkg }
    foreach ($release in $sel.releases) {
        $info = $debIndex[$release].packages[$pkg]
        if (-not $info) { throw "Debian package $pkg not found in $release" }
        $url = "https://deb.debian.org/debian/$($info.filename)"
        $dlDir = Join-Path $Downloads "debian\$release"
        $debPath = Join-Path $dlDir (Split-Path $info.filename -Leaf)
        Invoke-Curl $url $debPath
        $debSha = Get-Sha256 $debPath
        if ($debSha -ne $info.sha256.ToLower()) { throw "Debian package sha mismatch for $($info.filename)" }
        $exRoot = Join-Path $Extract "debian\$release\$pkg"
        if (Test-Path $exRoot) { Remove-Item -Recurse -Force $exRoot }
        New-Item -ItemType Directory -Force -Path $exRoot | Out-Null
        Push-Location $exRoot
        & $ar x $debPath 2>&1 | Out-Null
        $arExit = $LASTEXITCODE
        Pop-Location
        if ($arExit -ne 0) { throw "ar failed for $debPath" }
        $dataArchive = Get-ChildItem $exRoot -Filter 'data.tar.*' | Select-Object -First 1
        if (-not $dataArchive) { throw "no data archive in $debPath" }
        $dataTar = Join-Path $exRoot 'data.tar'
        if ($dataArchive.Extension -eq '.xz') {
            Push-Location $exRoot
            & $seven x $dataArchive.Name -y 2>&1 | Out-Null
            $sevenExit = $LASTEXITCODE
            Pop-Location
            if ($sevenExit -ne 0 -or !(Test-Path $dataTar)) { throw "7zr xz extraction failed for $debPath" }
        } elseif ($dataArchive.Extension -eq '.gz') {
            # not expected for these releases; handle via .NET gzip if needed
            throw "unexpected gz data archive for $debPath"
        } else {
            throw "unsupported data archive $($dataArchive.Name) for $debPath"
        }
        $debOut = Join-Path $exRoot 'out'
        New-Item -ItemType Directory -Force -Path $debOut | Out-Null
        & $tar -xf $dataTar -C $debOut 2>&1 | Out-Null
        # tar may report errors for symlinks/man pages on Windows; sample files still extract.
        $copyright = Join-Path $debOut "usr\share\doc\$pkg\copyright"
        $copyrightSha = ''
        if (Test-Path $copyright) { $copyrightSha = Get-Sha256 $copyright }
        $knownDebLicense = @{
            'coreutils' = 'GPL-3.0-or-later'
            'grep' = 'GPL-3.0-or-later'
            'sed' = 'GPL-3.0-or-later (programs; manual GFDL-1.3-or-later)'
            'gzip' = 'GPL-3.0-or-later'
            'tar' = 'GPL-3.0-or-later'
            'findutils' = 'GPL-3.0-or-later (programs; docs GFDL-1.3-or-later; Debian copyright Files:* stanza reports GFDL-NIV-1.3+)'
            'binutils-x86-64-linux-gnu' = 'GPL-3.0-or-later (programs; some libraries LGPL-3.0-or-later; docs GFDL-1.3-or-later)'
        }
        $licenseText = $knownDebLicense[$pkg]
        if (-not $licenseText) { $licenseText = 'unknown' }
        $licenseEvidence = if ($copyrightSha) { "Debian package copyright member usr/share/doc/$pkg/copyright sha256=$copyrightSha; license summary: $licenseText" } else { "binutils-x86-64-linux-gnu has no own copyright file; license per Debian source package binutils (programs GPL-3.0-or-later, some libraries LGPL-3.0-or-later, docs GFDL-1.3-or-later)" }
        $allFiles = Get-ChildItem $debOut -Recurse -File -ErrorAction SilentlyContinue
        foreach ($target in $sel.targets[$release]) {
            $pattern = if ($pkg -like 'binutils*') { '(^|-)' + [regex]::Escape($target) + '$' } else { '^' + [regex]::Escape($target) + '$' }
            $found = $null
            foreach ($f in $allFiles) {
                if ($f.Name -match $pattern -and (Test-Magic $f.FullName 'ELF')) { $found = $f; break }
            }
            if (-not $found) {
                # search again by suffix for binutils with alternate names
                foreach ($f in $allFiles) {
                    if ($f.Name.EndsWith($target) -and (Test-Magic $f.FullName 'ELF')) { $found = $f; break }
                }
            }
            if (-not $found) { throw "ELF target $target not found in $pkg $release" }
            $verSan = $info.version -replace '[^A-Za-z0-9]+','_'
            $relSan = $release
            $sampleId = "debian_${pkg}_${relSan}_${verSan}_$target"
            $meta = @{
                project=$debProject; source_kind='debian_official_package_member'; source_version="$($info.version) ($release)"
                license=$licenseText
                license_url="https://metadata.ftp-master.debian.org/changelogs/main/$($pkg.Substring(0,1))/$pkg/"
                license_evidence=$licenseEvidence
                compiler_toolchain='Debian binary package build (GCC/glibc; exact compiler version not in package manifest)'
                build_flags='Debian package build; exact flags not declared in binary manifest'
                provenance_url=$url
                source_archive_sha256=$debSha
                local_reference=$null
                notes="Debian $release $pkg version $($info.version) member $($found.Name); .deb verified against $release Packages.gz SHA256"
            }
            Copy-Sample $found.FullName $sampleId 'ELF' $meta
        }
    }
}

# =====================================================================
# 3. Local open-source Windows PE binaries (Git for Windows, MinGW WinLibs)
# =====================================================================
$gitVersions = @{}
foreach ($line in Get-Content 'C:\Program Files\Git\etc\package-versions.txt') {
    if ($line -match '^(\S+)\s+(.+)$') { $gitVersions[$Matches[1]] = $Matches[2].Trim() }
}
$gitReleaseHtml = Get-Content 'C:\Program Files\Git\ReleaseNotes.html' -Raw
$gitWinVerMatch = [regex]::Match($gitReleaseHtml, 'Git for Windows v([^<\s]+)')
$gitWinVersion = if ($gitWinVerMatch.Success) { $gitWinVerMatch.Groups[1].Value } else { $gitVersions['mingw-w64-ucrt-x86_64-git'] }
$gitLicenseFileSha = Get-Sha256 'C:\Program Files\Git\LICENSE.txt'
$gitLocal = @(
    @{ name='bash.exe'; path='C:\Program Files\Git\usr\bin\bash.exe'; project='bash'; version=$gitVersions['bash']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/bash/' },
    @{ name='awk.exe'; path='C:\Program Files\Git\usr\bin\awk.exe'; project='gawk'; version=$gitVersions['gawk']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/gawk/' },
    @{ name='cat.exe'; path='C:\Program Files\Git\usr\bin\cat.exe'; project='coreutils'; version=$gitVersions['coreutils']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/coreutils/' },
    @{ name='ls.exe'; path='C:\Program Files\Git\usr\bin\ls.exe'; project='coreutils'; version=$gitVersions['coreutils']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/coreutils/' },
    @{ name='sort.exe'; path='C:\Program Files\Git\usr\bin\sort.exe'; project='coreutils'; version=$gitVersions['coreutils']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/coreutils/' },
    @{ name='grep.exe'; path='C:\Program Files\Git\usr\bin\grep.exe'; project='grep'; version=$gitVersions['grep']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/grep/' },
    @{ name='sed.exe'; path='C:\Program Files\Git\usr\bin\sed.exe'; project='sed'; version=$gitVersions['sed']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/sed/' },
    @{ name='gzip.exe'; path='C:\Program Files\Git\usr\bin\gzip.exe'; project='gzip'; version=$gitVersions['gzip']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/gzip/' },
    @{ name='tar.exe'; path='C:\Program Files\Git\usr\bin\tar.exe'; project='tar'; version=$gitVersions['tar']; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/tar/' },
    @{ name='git.exe'; path='C:\Program Files\Git\cmd\git.exe'; project='git'; version="$gitWinVersion (Git for Windows; package git $($gitVersions['mingw-w64-ucrt-x86_64-git']))"; license='GPL-2.0-only'; upstream='https://git-scm.com/' }
)
foreach ($item in $gitLocal) {
    if (!(Test-Path $item.path)) { throw "missing local Git binary $($item.path)" }
    $verSan = ($item.version -replace '[^A-Za-z0-9]+','_')
    $sampleId = "local_gitfw_$($item.project)_$($item.name -replace '\.exe$','')"
    $meta = @{
        project=$item.project; source_kind='local_installed_open_source_binary'; source_version=$item.version
        license=$item.license
        license_url=$item.upstream
        license_evidence="Git for Windows package-versions.txt: $($item.project) $($item.version); Git for Windows LICENSE.txt sha256=$gitLicenseFileSha; upstream project license"
        compiler_toolchain='MSYS2/MinGW-w64 GCC runtime (Git for Windows build; package gcc-libs ' + $gitVersions['gcc-libs'] + ')'
        build_flags='Git for Windows distribution binary; exact flags not recorded'
        provenance_url=$item.upstream; source_archive_sha256=''; local_reference=$item.path
        notes="Installed Git for Windows binary; no execution; provenance from package-versions.txt"
    }
    Copy-Sample $item.path $sampleId 'PE' $meta
}

$mingwBin = Split-Path $gcc -Parent
$mingwLocal = @(
    @{ name='gcc.exe'; project='gcc'; license='GPL-3.0-or-later WITH GCC-exception-3.1'; upstream='https://gcc.gnu.org/' },
    @{ name='ld.exe'; project='binutils'; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/binutils/' },
    @{ name='objdump.exe'; project='binutils'; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/binutils/' },
    @{ name='strip.exe'; project='binutils'; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/binutils/' },
    @{ name='as.exe'; project='binutils'; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/binutils/' },
    @{ name='nm.exe'; project='binutils'; license='GPL-3.0-or-later'; upstream='https://www.gnu.org/software/binutils/' }
)
foreach ($item in $mingwLocal) {
    $p = Join-Path $mingwBin $item.name
    if (!(Test-Path $p)) { throw "missing MinGW binary $p" }
    $sampleId = "local_mingw_$($item.project)_$($item.name -replace '\.exe$','')"
    $meta = @{
        project=$item.project; source_kind='local_installed_open_source_binary'; source_version='GCC 16.2.0 / WinLibs POSIX UCRT package'
        license=$item.license; license_url=$item.upstream
        license_evidence="Installed WinLibs POSIX UCRT package (GCC 16.2.0); upstream project license $($item.upstream)"
        compiler_toolchain='GCC 16.2.0 (WinLibs POSIX UCRT)'
        build_flags='WinLibs distribution binary; exact flags not recorded'
        provenance_url='https://winlibs.com/'; source_archive_sha256=''; local_reference=$p
        notes="Installed WinLibs MinGW-w64 binary; no execution"
    }
    Copy-Sample $p $sampleId 'PE' $meta
}

# =====================================================================
# 4. Controlled builds from one small source (same-origin variants)
# =====================================================================
$ctrlDir = Join-Path $Art 'dataset\controlled'
New-Item -ItemType Directory -Force -Path $ctrlDir | Out-Null
$sourcePath = Join-Path $ctrlDir 'controlled_source.c'
$sourceCode = @'
/* LayerTrace V0.3.1 controlled evaluation source (CC0-1.0). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static unsigned long mix(unsigned long x) {
    x ^= x >> 13;
    x *= 0x5bd1e995UL;
    x ^= x >> 15;
    return x;
}

static int hash_text(const char *text) {
    unsigned long h = 1469598103934665603UL;
    for (size_t i = 0; i < strlen(text); i++) {
        h ^= (unsigned char)text[i];
        h *= 1099511628211UL;
        h = mix(h);
    }
    return (int)(h & 0x7fffffffUL);
}

int main(int argc, char **argv) {
    const char *defaults[] = {"alpha", "beta", "gamma", "delta", "epsilon"};
    int total = 0;
    if (argc > 1) {
        for (int i = 1; i < argc; i++) total += hash_text(argv[i]);
    } else {
        for (int i = 0; i < 5; i++) total += hash_text(defaults[i]);
    }
    printf("controlled-eval checksum=%d items=%d\n", total, argc > 1 ? argc - 1 : 5);
    return total & 0x7f;
}
'@
Set-Content -Path $sourcePath -Value $sourceCode -Encoding ASCII
$sourceSha = Get-Sha256 $sourcePath
$env:PATH = "$mingwBin;$env:PATH"
$variants = @(
    @{ id='o0'; flags=@('-O0','-g') },
    @{ id='o2'; flags=@('-O2') },
    @{ id='os'; flags=@('-Os') },
    @{ id='o2_stripped'; flags=@('-O2','-s') },
    @{ id='o2_gc'; flags=@('-O2','-fno-ident','-Wl,--gc-sections') }
)
foreach ($variant in $variants) {
    $outDir = Join-Path $Extract "controlled\$($variant.id)"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $outExe = Join-Path $outDir "controlled_$($variant.id).exe"
    & $gcc @($sourcePath) @($variant.flags) -o $outExe 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0 -or !(Test-Path $outExe)) { throw "controlled build failed: $($variant.id)" }
    $flagsText = ($variant.flags -join ' ')
    $meta = @{
        project='controlled-build'; source_kind='controlled_build'; source_version="controlled_source.c sha256=$sourceSha variant=$($variant.id)"
        license='CC0-1.0'; license_url="file:///$($sourcePath.Replace('\','/'))"
        license_evidence='Source authored for this evaluation and dedicated to public domain (CC0-1.0); see dataset/controlled/controlled_source.c'
        compiler_toolchain='GCC 16.2.0 (WinLibs POSIX UCRT)'
        build_flags="$flagsText (x86_64 PE, dynamic msvcrt as produced by GCC defaults)"
        provenance_url='local controlled build'; source_archive_sha256=''; local_reference=$sourcePath
        notes="Controlled same-origin build of one source file with flags: $flagsText; binary not executed"
    }
    Copy-Sample $outExe ("controlled_" + $variant.id) 'PE' $meta
}

# =====================================================================
# Manifest / provenance / license artifacts
# =====================================================================
$manifestPath = Join-Path $Art 'dataset\dataset-manifest.json'
$manifest = [ordered]@{
    schema_version = 'layertrace.v031.dataset.manifest.v1'
    created_local = (Get-Date -Format o)
    corpus_root_local = $Corpus
    notes = @(
        'Real-world open-source binaries only; no malware samples; samples are stored outside the repository under D:\v031-corpus/samples and are never executed.',
        'Splits are assigned per origin project, never per file, so no project appears in more than one split.',
        'Controlled builds come from one authored CC0 source compiled with different flags.',
        'GitHub assets are official project release assets; ripgrep and jq assets are verified against release sha256 sidecars/sha256sum.txt.',
        'Debian packages are official deb.debian.org bookworm/bullseye packages verified against the release Packages.gz SHA256.',
        'Local binaries are existing installed open-source Git for Windows and WinLibs GCC/binutils binaries referenced from package-versions.txt.'
    )
    download_helper = [ordered]@{ seven_zip_standalone = '7zr.exe (7-Zip 26.04, public domain/LGPL)'; sha256 = $toolSha; purpose = 'extract data.tar.xz only; no sample executed' }
    samples = $samples
}
$manifest | ConvertTo-Json -Depth 12 | Set-Content -Path $manifestPath -Encoding UTF8
$samples | ConvertTo-Json -Depth 12 | Set-Content -Path (Join-Path $Art 'dataset\provenance-records.json') -Encoding UTF8

$licenseRecords = $samples | ForEach-Object {
    [pscustomobject][ordered]@{
        sample_id=$_.sample_id; project=$_.project; origin_group=$_.origin_group; source_kind=$_.source_kind
        source_version=$_.source_version; license=$_.license; license_url=$_.license_url; license_evidence=$_.license_evidence
    }
}
$licenseRecords | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $Art 'dataset\license-records.json') -Encoding UTF8

$manifestLines = foreach ($s in ($samples | Sort-Object sample_id)) { "$($s.sha256)  $($s.sample_id)  $($s.storage_relative_path)" }
Set-Content -Path (Join-Path $Art 'dataset\dataset-samples.sha256') -Value $manifestLines -Encoding ASCII

$summary = [ordered]@{
    schema_version = 'layertrace.v031.dataset.summary.v1'
    total_files = $samples.Count
    total_bytes = ($samples | Measure-Object size_bytes -Sum).Sum
    by_format = @($samples | Group-Object format_expected | Sort-Object Name | ForEach-Object { [ordered]@{ key=$_.Name; count=$_.Count } })
    by_split = @($samples | Group-Object split | Sort-Object Name | ForEach-Object { [ordered]@{ key=$_.Name; count=$_.Count } })
    by_project = @($samples | Group-Object project | Sort-Object Name | ForEach-Object { [ordered]@{ project=$_.Name; origin_group=$_.Name; split=$_.Group[0].split; files=$_.Count; formats=@($_.Group | Group-Object format_expected | Sort-Object Name | ForEach-Object { "$($_.Name):$($_.Count)" }); versions=@($_.Group | Select-Object -ExpandProperty source_version -Unique) } })
    by_source_kind = @($samples | Group-Object source_kind | Sort-Object Name | ForEach-Object { [ordered]@{ key=$_.Name; count=$_.Count } })
    provenance_records = 'dataset/provenance-records.json'
    license_records = 'dataset/license-records.json'
    sha256_manifest = 'dataset/dataset-samples.sha256'
}
$summary | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $Art 'dataset\dataset-summary.json') -Encoding UTF8
$splitText = (($summary.by_split | ForEach-Object { "$($_.key)=$($_.count)" }) -join ',')
$formatText = (($summary.by_format | ForEach-Object { "$($_.key)=$($_.count)" }) -join ',')
Write-Output ("DATASET_BUILT files={0} bytes={1} splits={2} formats={3}" -f $samples.Count, $summary.total_bytes, $splitText, $formatText)
