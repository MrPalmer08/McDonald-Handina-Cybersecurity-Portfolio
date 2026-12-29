# Detection Notes — Home Lab Observations

## Windows Authentication Events

| Event ID | Meaning | Common SOC Use |
|----------|---------|----------------|
| 4624 | Successful logon | Baseline normal activity |
| 4625 | Failed logon | Brute force / password spray |
| 4648 | Explicit credentials | Lateral movement / credential theft |
| 4740 | Account lockout | Successful brute force indicator |
| 4769 | Kerberos service ticket | Kerberoasting detection |

## Practical Observations from Lab
- High volume of 4625 events from a single source can indicate password spraying.
- 4648 events should be reviewed for unexpected process names or target accounts.
- Combining 4625 + 4648 in a short time window is a useful triage signal.

## Tools Used
- Splunk (SPL searches)
- Wazuh (endpoint agent + rules)
- Sysmon (process and network telemetry)
- Windows Security auditing (advanced audit policy enabled)
