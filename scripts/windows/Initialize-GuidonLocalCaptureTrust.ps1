# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the Guidon
# Source Review License, Version 1.0, found in the repository root LICENSE file.
# Administrator-only fresh lab provisioning. Never use to repair existing state.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$WorkerSID,
    [Parameter(Mandatory=$true)][string]$PublicKeyPath,
    [Parameter(Mandatory=$true)][string]$ExpectedKeyPin
)
$ErrorActionPreference='Stop'
if (-not [Environment]::Is64BitProcess) { throw '64-bit PowerShell required' }
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required' }
$sid=New-Object Security.Principal.SecurityIdentifier($WorkerSID)
if ($sid.Value -cne $WorkerSID) { throw 'Canonical SID required' }
$account=Get-ADServiceAccount -Identity $sid.Value
if ($account.SID.Value -cne $sid.Value -or $account.ObjectClass -ne 'msDS-GroupManagedServiceAccount') { throw 'Exact gMSA required' }
if ($ExpectedKeyPin -cnotmatch '^sha256:[0-9a-f]{64}$') { throw 'Independent SHA-256 pin required' }
$stream=[IO.File]::OpenRead($PublicKeyPath)
try {
    if ($stream.Length -ne 32) { throw 'Expected raw 32-byte Ed25519 public key' }
    $key=New-Object byte[] 32
    $offset=0
    while ($offset -lt 32) {
        $n=$stream.Read($key,$offset,32-$offset)
        if ($n -eq 0) { throw 'Short public key read' }
        $offset+=$n
    }
} finally { $stream.Dispose() }
$sha=[Security.Cryptography.SHA256]::Create()
try { $actual='sha256:'+([BitConverter]::ToString($sha.ComputeHash($key))).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
if ($actual -cne $ExpectedKeyPin) { throw 'Public key does not match independently supplied pin' }

$root='SOFTWARE\Iron Signal Systems\Guidon\LocalCapture'
$base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
$admin='O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)'
$trust="O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${WorkerSID})"
$state="O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;;0x2000d;;;${WorkerSID})(A;CIIO;0x2001f;;;${WorkerSID})(A;CIIO;RC;;;OW)"
# .NET RegistrySecurity applies explicit protected DACL and owner at creation.
function New-ProtectedKey([Microsoft.Win32.RegistryKey]$Parent,[string]$Name,[string]$Sddl) {
    $existing=$Parent.OpenSubKey($Name)
    if ($null -ne $existing) { $existing.Dispose(); throw "Existing key: $Name" }
    $security=New-Object Security.AccessControl.RegistrySecurity
    $security.SetSecurityDescriptorSddlForm($Sddl,[Security.AccessControl.AccessControlSections]'Owner,Access')
    $k=$Parent.CreateSubKey($Name,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,$security)
    if ($null -eq $k) { throw "Unable to create $Name" }
    $k
}
try {
    $existing=$base.OpenSubKey($root)
    if ($null -ne $existing) { $existing.Dispose(); throw 'LocalCapture already exists; refuse reset or repair' }
    # Provisioning must occur with the worker stopped and no concurrent administrator.
    $r=New-ProtectedKey $base $root $admin
    try {
        $t=New-ProtectedKey $r 'Trust' $trust
        try {
            $t.SetValue('PublicKey',$key,[Microsoft.Win32.RegistryValueKind]::Binary)
            $t.SetValue('KeyPin',[Text.Encoding]::ASCII.GetBytes($actual),[Microsoft.Win32.RegistryValueKind]::Binary)
            $t.Flush()
        } finally { $t.Dispose() }
        $s=New-ProtectedKey $r 'State' $admin
        try {
            foreach ($name in @('Operations','Destinations')) {
                $k=New-ProtectedKey $s $name $state
                try { $k.Flush() } finally { $k.Dispose() }
            }
            $s.Flush()
        } finally { $s.Dispose() }
        $r.Flush()
    } finally { $r.Dispose() }
} finally { $base.Dispose() }
Write-Output 'LOCAL_CAPTURE_PROVISIONED_NATIVE_VERIFICATION_PENDING'
