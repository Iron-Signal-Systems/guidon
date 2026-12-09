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
if (-not (Test-ADServiceAccount -Identity $account)) { throw 'gMSA not usable on this host' }

$key='HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
$acl=Get-Acl -LiteralPath $key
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
$existing=@(Get-WorkerRules $acl)
if ($existing.Count -gt 0) {
    if ($existing.Count -ne 1 -or -not (Test-ExactRule $existing[0])) {
        throw 'Existing worker-specific ACE differs; review without automatic repair'
    }
    Write-Output 'NTDS_QUERY_VALUES_ACE_ALREADY_PRESENT'
    return
}
if (-not $PSCmdlet.ShouldProcess($key,"Grant only QueryValues to $WorkerSID on this key")) { return }
$rule=[Security.AccessControl.RegistryAccessRule]::new($sid,$rights,$inherit,$prop,$allow)
$acl.AddAccessRule($rule)
Set-Acl -LiteralPath $key -AclObject $acl
$verified=@(Get-WorkerRules (Get-Acl -LiteralPath $key))
if ($verified.Count -ne 1 -or -not (Test-ExactRule $verified[0])) { throw 'Exact ACE verification failed; review the applied ACL' }
$verified | Format-List IdentityReference,RegistryRights,InheritanceFlags,PropagationFlags,AccessControlType,IsInherited
Write-Output 'NTDS_QUERY_VALUES_ACE_PROVISIONED_NATIVE_WORKER_RETEST_REQUIRED'
