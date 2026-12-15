# SOC Simulator: Suspicious Parent-Child Relationship(`rdpclip.exe`)

## Incident Summary
* **Platform:** Tryhackme (SOC Simulator)
* **Alert Name:** Suspicious Parent Child Relationship
* **Host Involved:** `win-3450`
* **User Account:** ` michael.ascot`
* **Tools Used:** Splunk SIEM, Sysmon logs
* **Veredict:** False Positive

* ---

* ## 1. Alert Overview
  An alert was triggered for a **Suspicious Parent-Child Relationship** on host `win-3450 involving the execution of `rdpclip.exe` spawned by `svchost.exe`. The objective of this investigation was to validate the legitimacy of the binary, examine its execution path and command-line arguments, identify the active user account, and determine whether this activity indicated malicious behavior or normal Remote Desktop Protocol (RDP) operations.

  ---

  ## 2. Investigation Process

  ### Step 1 : Locating the Event in Splunk
  To analyze the process creation event associated with the alert, I queried Splunk across all indexes for the affected host and executable:

  ```splunk
  index=* "win-3450" "rdpclip.exe"
  ```

<img width="1919" height="817" alt="Screen Shot 2026-12-14 at 9 20 42 PM" src="https://github.com/user-attachments/assets/7f01f637-f019-4f98-84cb-79f422d81fe8" />
<img width="509" height="307" alt="Screen Shot 2026-12-14 at 9 19 13 PM" src="https://github.com/user-attachments/assets/7f7285b4-3524-497f-8731-dabd2c659d99" />

### Step 2: Process & Execution Analysis
Reviewing the Sysmon Event Code `1` (`ProcessCreate`) log at `12/02/2026 04:10:59.763 AM` revealed the following key artifacts:
* **Executable Name:** ` rdpclip.exe` (PID: `3587`)
* **Command Line:** `rdpclip`
* **Working Directory / Full Path:** `C:\Windows\systems32\rdpclip.exe`
* **Parent Process:** `svchost.exe` (PID: `3855`)

### Step 3: User Account Correlation
Because the specific Sysmon process creation log for `rdpclip.exe` did not explicitly populate a `User` field, I broadened the Splunk search to review the timeline of activity on `win-3450`:

```splunk
index=* "win-3450"
```
By correlating earlier Sysmon `ProcessCreate` logs on the same host (specifically at ` 04:04:16 AM`), I identified the active user profile via the working directory path `C:\Users\michael.ascot\Desktop\`. confirming the involved user account as **`michael.ascot`**.

<img width="647" height="250" alt="Screen Shot 2026-12-14 at 9 23 21 PM" src="https://github.com/user-attachments/assets/615b361f-86a7-4e2e-abc6-7a6836fde6f9" />
<img width="1624" height="896" alt="Screen Shot 2026-12-14 at 9 29 37 PM" src="https://github.com/user-attachments/assets/4837b372-338d-442e-8c16-b681e73e8bb3" />
---

## 3. Conclusion & Verdict
* **Classification:** **False Positive**
* **Justification:** `rdpclip.exe` is a legitimate, native Windows utility responsible for managing clipboard synchronization (copy/paste functionality) during Remote Desktop (RDP) sessions. The binary was executed from its expected system directory (`C:\Windows\system32\`), ran with standard command-line arguments, and was spawned by its legitimate parent service(`svchost.exe`). Surrounding system events (such as `spoolsv.exe` printer redirection activity) further corroborated standard RDP sessions initialization without signs of compromise.
* **Action Taken:** Closed the alert as a False Positive with full entity documentation.

<img width="1486" height="715" alt="Screen Shot 2026-12-14 at 9 49 46 PM" src="https://github.com/user-attachments/assets/70993643-1175-41ef-9db7-61c6bc526804" />

  
