<#
.SYNOPSIS
Signs NetSafe.exe with an Authenticode certificate (SHA-256 + RFC 3161 timestamp).

.DESCRIPTION
Modes:
  (default)        use a code-signing certificate already in Cert:\CurrentUser\My
                   (or Cert:\LocalMachine\My); pick one with -Thumbprint if there are several
  -SelfSigned      reuse (or create) the self-signed NetSafe code-signing certificate
                   (RSA 3072, SHA-256, EKU Code Signing, 3 years) in Cert:\CurrentUser\My,
                   export its public part to codesign\NetSafe-codesign.cer and trust it on this
                   machine (LocalMachine\Root + LocalMachine\TrustedPublisher; needs elevation)
  -PfxPath <file>  import a PFX (password from -PfxPassword or $env:NETSAFE_SIGN_PFX_PASSWORD),
                   sign, then remove the imported certificate from the store again
  -VerifyOnly      only print the Authenticode status of -Path and exit 0 when it is Valid

The script only signs the file passed in -Path (default: dist\NetSafe.exe) and prints the
SHA-256 before and after signing. Exit code 0 only when the resulting signature is Valid.
Self-signed signatures are trusted only on machines where NetSafe-codesign.cer was added to
the Trusted Root store; a SmartScreen-trusted signature needs a certificate from a public CA
(see README "Code signing").
#>
[CmdletBinding()]
param(
  [string]$Path,
  [string]$Thumbprint,
  [switch]$SelfSigned,
  [string]$PfxPath,
  [string]$PfxPassword,
  [string]$TimestampServer = 'http://timestamp.digicert.com',
  [switch]$NoTimestamp,
  [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not $Path) { $Path = Join-Path $repo 'dist\NetSafe.exe' }
if (-not (Test-Path -LiteralPath $Path)) { Write-Output ("ERROR: file not found: " + $Path); exit 2 }
$Path = (Resolve-Path -LiteralPath $Path).Path

function Get-Sha256([string]$p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }

function Show-Signature([string]$p) {
  $v = Get-AuthenticodeSignature -FilePath $p
  Write-Host ("verify: status=" + $v.Status + " type=" + $v.SignatureType + " message=" + $v.StatusMessage)
  if ($v.SignerCertificate) {
    Write-Host ("signer=" + $v.SignerCertificate.Subject + " thumbprint=" + $v.SignerCertificate.Thumbprint)
  }
  if ($v.TimeStamperCertificate) {
    Write-Host ("timestamp=" + $v.TimeStamperCertificate.NotBefore.ToString('yyyy-MM-dd HH:mm') + " " + $v.TimeStamperCertificate.Subject.Split(',')[0])
  } else {
    Write-Host 'timestamp=NO'
  }
  return $v
}

if ($VerifyOnly) {
  $v = Show-Signature $Path
  if ($v.Status -eq 'Valid') { exit 0 } else { exit 1 }
}

$cert = $null
$importedThumb = $null

if ($SelfSigned) {
  $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -eq 'CN=NetSafe Self-Signed Code Signing, O=NetSafe' -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
  if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=NetSafe Self-Signed Code Signing, O=NetSafe' -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(3) -KeyExportPolicy NonExportable
    Write-Output ("created self-signed code-signing certificate " + $cert.Thumbprint)
  } else {
    Write-Output ("using existing self-signed certificate " + $cert.Thumbprint)
  }
  $dir = Join-Path $repo 'codesign'
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  $cer = Join-Path $dir 'NetSafe-codesign.cer'
  Export-Certificate -Cert $cert -FilePath $cer -Force | Out-Null
  Write-Output ("public certificate: " + $cer)
  foreach ($store in 'Cert:\LocalMachine\Root','Cert:\LocalMachine\TrustedPublisher') {
    try {
      $existing = Get-ChildItem $store -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }
      if (-not $existing) {
        Import-Certificate -FilePath $cer -CertStoreLocation $store | Out-Null
        Write-Output ("trusted in " + $store)
      } else {
        Write-Output ("already trusted in " + $store)
      }
    } catch {
      Write-Output ("WARNING: could not import into " + $store + ": " + $_.Exception.Message)
    }
  }
}
elseif ($PfxPath) {
  if (-not (Test-Path -LiteralPath $PfxPath)) { Write-Output ("ERROR: pfx file not found: " + $PfxPath); exit 2 }
  if (-not $PfxPassword) { $PfxPassword = $env:NETSAFE_SIGN_PFX_PASSWORD }
  if (-not $PfxPassword) { Write-Output 'ERROR: -PfxPassword or NETSAFE_SIGN_PFX_PASSWORD is required'; exit 2 }
  $sec = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
  $cert = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation Cert:\CurrentUser\My -Password $sec
  $importedThumb = $cert.Thumbprint
  Write-Output ("imported certificate " + $cert.Thumbprint + " (" + $cert.Subject + ")")
}
else {
  $all = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue)
  if ($all.Count -eq 0) { $all = @(Get-ChildItem Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue) }
  if ($all.Count -gt 0) {
    if ($Thumbprint) {
      $cert = $all | Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1
    } else {
      $cert = $all | Sort-Object NotAfter -Descending | Select-Object -First 1
    }
  }
  if (-not $cert) { Write-Output 'ERROR: no code-signing certificate found. Use -SelfSigned, -PfxPath, or install a certificate first.'; exit 2 }
}
if ($Thumbprint -and $cert.Thumbprint -ne $Thumbprint) { Write-Output ("ERROR: certificate " + $Thumbprint + ' not found'); exit 2 }

$before = Get-Sha256 $Path
Write-Output ("file: " + $Path + " (" + (Get-Item -LiteralPath $Path).Length + " bytes) sha256=" + $before)
try {
  if ($NoTimestamp) {
    $r = Set-AuthenticodeSignature -FilePath $Path -Certificate $cert -HashAlgorithm SHA256
  } else {
    $r = Set-AuthenticodeSignature -FilePath $Path -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampServer
  }
  Write-Output ("sign result: " + $r.Status + " - " + $r.StatusMessage)
} catch {
  Write-Output ("ERROR: signing failed: " + $_.Exception.Message)
  if ($importedThumb) { Remove-Item ("Cert:\CurrentUser\My\" + $importedThumb) -Force -ErrorAction SilentlyContinue }
  exit 1
}
if ($importedThumb) { Remove-Item ("Cert:\CurrentUser\My\" + $importedThumb) -Force -ErrorAction SilentlyContinue }

$v = Show-Signature $Path
$after = Get-Sha256 $Path
Write-Output ("signed sha256=" + $after + " (" + (Get-Item -LiteralPath $Path).Length + " bytes)")
if ($v.Status -eq 'Valid') { Write-Output 'OK: signature is Valid'; exit 0 } else { Write-Output ('FAILED: signature status ' + $v.Status); exit 1 }
