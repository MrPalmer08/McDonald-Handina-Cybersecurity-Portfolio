# Splunk SPL Queries — SOC Triage Practice

These are example SPL queries used during home-lab Windows Security event analysis (66,969+ events collected from a Windows Server 2022 Domain Controller and endpoints).

## Failed Logon Investigation (Event ID 4625)

```spl
index=win_security EventCode=4625
| stats count by Account_Name, Source_Network_Address, Failure_Reason
| sort -count
| head 20
```

## Successful Logons After Failures (Potential Brute Force)

```spl
index=win_security EventCode=4625
| stats count as failed_count by Account_Name
| where failed_count > 5
| join Account_Name 
  [ search index=win_security EventCode=4624 
    | stats count as success_count by Account_Name ]
| where success_count > 0
| table Account_Name, failed_count, success_count
```

## Explicit Credential Use (Event ID 4648)

```spl
index=win_security EventCode=4648
| stats count by Account_Name, Target_Account_Name, Process_Name
| sort -count
```

## Account Lockouts (Event ID 4740)

```spl
index=win_security EventCode=4740
| table _time, Account_Name, Caller_Computer_Name, Target_Account_Name
| sort -_time
```

## Notes
- All data is from an isolated VMware lab (letsdefend.local domain).
- Queries are for educational practice only.
- Mapped to MITRE ATT&CK: T1110 (Brute Force), T1078 (Valid Accounts).
