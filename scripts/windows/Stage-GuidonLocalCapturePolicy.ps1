# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the Guidon
# Source Review License, Version 1.0, found in the repository root LICENSE file.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$WorkerSID,
    [Parameter(Mandatory=$true)][string]$PayloadPath,
    [Parameter(Mandatory=$true)][string]$SignaturePath
)
$ErrorActionPreference='Stop'
if (-not [Environment]::Is64BitProcess) { throw '64-bit PowerShell required' }
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required' }
$sid=New-Object Security.Principal.SecurityIdentifier($WorkerSID)
if ($sid.Value -cne $WorkerSID) { throw 'Canonical worker SID required' }
$account=Get-ADServiceAccount -Identity $sid.Value
if ($account.SID.Value -cne $sid.Value -or $account.ObjectClass -ne 'msDS-GroupManagedServiceAccount') { throw 'Exact gMSA required' }
function Read-Artifact([string]$Path) {
    $stream=[IO.File]::OpenRead($Path)
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt 8192) { throw 'Invalid artifact size' }
        $bytes=New-Object byte[] ([int]$stream.Length)
        $offset=0
        while ($offset -lt $bytes.Length) {
            $n=$stream.Read($bytes,$offset,$bytes.Length-$offset)
            if ($n -eq 0) { throw 'Short artifact read' }
            $offset+=$n
        }
        if ($stream.ReadByte() -ne -1) { throw 'Artifact grew during read' }
        return ,$bytes
    } finally { $stream.Dispose() }
}
$payload=Read-Artifact $PayloadPath
$signature=Read-Artifact $SignaturePath
$base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
try {
    $root=$base.OpenSubKey('SOFTWARE\Iron Signal Systems\Guidon\LocalCapture',$true)
    if ($null -eq $root) { throw 'Provision local capture trust first' }
    try {
        $existing=$root.OpenSubKey('Policy')
        if ($null -ne $existing) { $existing.Dispose(); throw 'Existing staged policy; refuse overwrite' }
        $security=New-Object Security.AccessControl.RegistrySecurity
        $security.SetSecurityDescriptorSddlForm("O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${WorkerSID})",[Security.AccessControl.AccessControlSections]'Owner,Access')
        $key=$root.CreateSubKey('Policy',[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,$security)
        if ($null -eq $key) { throw 'Policy key creation failed' }
        try {
            $key.SetValue('Payload',$payload,[Microsoft.Win32.RegistryValueKind]::Binary)
            $key.SetValue('Signature',$signature,[Microsoft.Win32.RegistryValueKind]::Binary)
            $key.Flush()
        } finally { $key.Dispose() }
    } finally { $root.Dispose() }
} finally { $base.Dispose() }
Write-Output 'LOCAL_CAPTURE_POLICY_STAGED_VERIFICATION_PENDING'
