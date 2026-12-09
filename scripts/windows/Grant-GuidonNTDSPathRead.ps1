# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the Guidon
# Source Review License, Version 1.0, found in the repository root LICENSE file.
# Explicit administrative provisioning; never invoked by the worker.
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedComputer,
    [Parameter(Mandatory=$true)][string]$WorkerSID
)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ine $ExpectedComputer) { throw 'Wrong computer' }
if (-not [Environment]::Is64BitProcess) { throw '64-bit PowerShell required' }
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required' }
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -notin 4,5) { throw 'Domain controller required' }
$sid=[Security.Principal.SecurityIdentifier]::new($WorkerSID)
if ($sid.Value -cne $WorkerSID) { throw 'Canonical SID required' }
$account=Get-ADServiceAccount -Identity $sid.Value
if ($account.SID.Value -cne $sid.Value -or $account.ObjectClass -ne 'msDS-GroupManagedServiceAccount') { throw 'Exact gMSA required' }
if (-not (Test-ADServiceAccount -Identity $account.SamAccountName)) { throw 'gMSA not usable on this host' }

$path='SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
$rights=[Security.AccessControl.RegistryRights]::QueryValues
$inherit=[Security.AccessControl.InheritanceFlags]::None
$prop=[Security.AccessControl.PropagationFlags]::None
$allow=[Security.AccessControl.AccessControlType]::Allow
function Get-WorkerRules($descriptor) {
    $descriptor.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq $sid.Value }
}
function Test-ExactRule($rule) {
    ($rule.RegistryRights -eq $rights -and
     $rule.InheritanceFlags -eq $inherit -and
     $rule.PropagationFlags -eq $prop -and
     $rule.AccessControlType -eq $allow -and
     -not $rule.IsInherited)
}
$base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
try {
    $access=[Security.AccessControl.AccessControlSections]::Access
    $key=$base.OpenSubKey($path,[Microsoft.Win32.RegistryKeyPermissionCheck]::Default,[Security.AccessControl.RegistryRights]::ReadPermissions)
    if ($null -eq $key) { throw 'NTDS Parameters unavailable; never create it' }
    try {
        $acl=$key.GetAccessControl($access)
        $existing=@(Get-WorkerRules $acl)
        if ($existing.Count -gt 0) {
            if ($existing.Count -ne 1 -or -not (Test-ExactRule $existing[0])) {
                throw 'Existing worker-specific ACE differs; review without automatic repair'
            }
            Write-Output 'NTDS_QUERY_VALUES_ACE_ALREADY_PRESENT'
            return
        }
        $before=$acl.GetSecurityDescriptorSddlForm($access)
        Write-Output "Original DACL: $before"
    } finally { $key.Dispose() }
    if (-not $PSCmdlet.ShouldProcess("HKLM\$path","Grant only QueryValues to $WorkerSID on this key")) { return }
    $mask=[Security.AccessControl.RegistryRights]::ReadPermissions -bor [Security.AccessControl.RegistryRights]::ChangePermissions
    # Managed SetAccessControl requires a writable RegistryKey instance.
    # The native access mask remains READ_CONTROL | WRITE_DAC only.
    $key=$base.OpenSubKey($path,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,$mask)
    if ($null -eq $key) { throw 'NTDS Parameters unavailable; never create it' }
    try {
        $acl=$key.GetAccessControl($access)
        if ($acl.GetSecurityDescriptorSddlForm($access) -cne $before) { throw 'DACL changed during provisioning; refuse' }
        $rule=[Security.AccessControl.RegistryAccessRule]::new($sid,$rights,$inherit,$prop,$allow)
        $acl.AddAccessRule($rule)
        $key.SetAccessControl($acl)
        $key.Flush()
    } finally { $key.Dispose() }
    $key=$base.OpenSubKey($path,[Microsoft.Win32.RegistryKeyPermissionCheck]::Default,[Security.AccessControl.RegistryRights]::ReadPermissions)
    if ($null -eq $key) { throw 'Cannot reopen NTDS Parameters for verification' }
    try {
        $verified=@(Get-WorkerRules ($key.GetAccessControl($access)))
        if ($verified.Count -ne 1 -or -not (Test-ExactRule $verified[0])) { throw 'Exact ACE verification failed; review the applied ACL' }
        $verified | Format-List IdentityReference,RegistryRights,InheritanceFlags,PropagationFlags,AccessControlType,IsInherited
        Write-Output 'NTDS_QUERY_VALUES_ACE_PROVISIONED_NATIVE_WORKER_RETEST_REQUIRED'
    } finally { $key.Dispose() }
} finally { $base.Dispose() }
