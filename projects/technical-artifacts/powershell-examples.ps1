# PowerShell examples used for Active Directory and endpoint triage practice
# Educational / lab use only

# List recent failed logons from Security event log
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-1)} |
    Select-Object TimeCreated, @{N='Account';E={$_.Properties[5].Value}}, @{N='Source';E={$_.Properties[19].Value}} |
    Group-Object Account | Sort-Object Count -Descending | Select-Object -First 10

# Check for locked accounts
Search-ADAccount -LockedOut | Select-Object Name, LockedOut, LastLogonDate

# Export recent authentication events for review
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4648; StartTime=(Get-Date).AddHours(-24)} |
    Export-Csv -Path "auth-events-last24h.csv" -NoTypeInformation
