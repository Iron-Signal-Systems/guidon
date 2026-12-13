# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the Guidon
# Source Review License, Version 1.0, found in the repository root LICENSE file.
# Fresh lab trust provisioning only. Stop worker; no concurrent admin changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$WorkerSID,
    [Parameter(Mandatory=$true)][string]$JobPublicKeyPath,
    [Parameter(Mandatory=$true)][string]$JobKeyPin,
    [Parameter(Mandatory=$true)][string]$ApprovalPublicKeyPath,
    [Parameter(Mandatory=$true)][string]$ApprovalKeyPin,
    [Parameter(Mandatory=$true)][string]$ProducerPublicKeyPath,
    [Parameter(Mandatory=$true)][string]$ProducerKeyPin,
    [Parameter(Mandatory=$true)][string]$RecoveryRecipientDERPath,
    [Parameter(Mandatory=$true)][string]$RecoveryRecipientPin,
    [Parameter(Mandatory=$true)][string]$ReviewedProfileSHA256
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
foreach ($pin in @($JobKeyPin,$ApprovalKeyPin,$ProducerKeyPin,$RecoveryRecipientPin,$ReviewedProfileSHA256)) {
    if ($pin -cnotmatch '^sha256:[0-9a-f]{64}$') { throw 'Independent canonical SHA-256 pin required' }
}
if (@(@($JobKeyPin,$ApprovalKeyPin,$ProducerKeyPin,$RecoveryRecipientPin) | Sort-Object -Unique).Count -ne 4) { throw 'Distinct authority and recipient pins required' }
function Read-PinnedPublicBytes([string]$Path,[string]$Pin,[int]$Min,[int]$Max) {
    $stream=[IO.File]::OpenRead($Path)
    try {
        if ($stream.Length -lt $Min -or $stream.Length -gt $Max) { throw 'Public key size outside profile' }
        $key=New-Object byte[] ([int]$stream.Length)
        $offset=0
        while ($offset -lt $key.Length) {
            $n=$stream.Read($key,$offset,$key.Length-$offset)
            if ($n -eq 0) { throw 'Short key read' }
            $offset+=$n
        }
    } finally { $stream.Dispose() }
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $actual='sha256:'+([BitConverter]::ToString($sha.ComputeHash($key))).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
    if ($actual -cne $Pin) { throw 'Public key pin mismatch' }
    return ,$key
}
$job=Read-PinnedPublicBytes $JobPublicKeyPath $JobKeyPin 32 32
$approval=Read-PinnedPublicBytes $ApprovalPublicKeyPath $ApprovalKeyPin 32 32
$producer=Read-PinnedPublicBytes $ProducerPublicKeyPath $ProducerKeyPin 32 32
$recipient=Read-PinnedPublicBytes $RecoveryRecipientDERPath $RecoveryRecipientPin 1 4096
# Native worker must validate canonical RSA SPKI, key size and exponent.
# This script verifies exact public bytes, not a private key container.
$root='SOFTWARE\Iron Signal Systems\Guidon\LocalADCapture'
$base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
$admin='O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)'
$trust="O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${WorkerSID})"
$state="O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;;0x2000d;;;${WorkerSID})(A;CIIO;0x2001f;;;${WorkerSID})(A;CIIO;RC;;;OW)"
function New-ProtectedKey([Microsoft.Win32.RegistryKey]$Parent,[string]$Name,[string]$Sddl) {
    $existing=$Parent.OpenSubKey($Name)
    if ($null -ne $existing) { $existing.Dispose(); throw "Existing key: $Name" }
    $security=New-Object Security.AccessControl.RegistrySecurity
    $security.SetSecurityDescriptorSddlForm($Sddl,[Security.AccessControl.AccessControlSections]'Owner,Access')
    $k=$Parent.CreateSubKey($Name,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,$security)
    if ($null -eq $k) { throw "Unable to create $Name" }
    return $k
}
try {
    $existing=$base.OpenSubKey($root)
    if ($null -ne $existing) { $existing.Dispose(); throw 'LocalADCapture exists; refuse reset or repair' }
    $r=New-ProtectedKey $base $root $admin
    try {
        $t=New-ProtectedKey $r 'Trust' $trust
        try {
            $values=@{
                JobPublicKey=$job; ApprovalPublicKey=$approval; ProducerPublicKey=$producer; RecoveryRecipientDER=$recipient
                JobKeyPin=[Text.Encoding]::ASCII.GetBytes($JobKeyPin)
                ApprovalKeyPin=[Text.Encoding]::ASCII.GetBytes($ApprovalKeyPin)
                ProducerKeyPin=[Text.Encoding]::ASCII.GetBytes($ProducerKeyPin)
                RecoveryRecipientPin=[Text.Encoding]::ASCII.GetBytes($RecoveryRecipientPin)
                ReviewedProfileSHA256=[Text.Encoding]::ASCII.GetBytes($ReviewedProfileSHA256)
            }
            foreach ($name in $values.Keys) { $t.SetValue($name,[byte[]]$values[$name],[Microsoft.Win32.RegistryValueKind]::Binary) }
            $t.Flush()
        } finally { $t.Dispose() }
        $s=New-ProtectedKey $r 'State' $admin
        try {
            foreach ($name in @('Operations','Jobs','Approvals','Nonces','Destinations','SnapshotJournals')) {
                $k=New-ProtectedKey $s $name $state
                try { $k.Flush() } finally { $k.Dispose() }
            }
            $s.Flush()
        } finally { $s.Dispose() }
        $r.Flush()
    } finally { $r.Dispose() }
} finally { $base.Dispose() }
Write-Output 'LOCAL_AD_CAPTURE_PUBLIC_TRUST_PROVISIONED_NATIVE_VERIFICATION_PENDING'
