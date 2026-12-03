# Detekcja #01 — PowerShell Execution (T1059.001)

## Technika MITRE ATT&CK

- **ID**: [T1059.001](https://attack.mitre.org/techniques/T1059/001/)
- **Taktyka**: Execution
- **Opis techniki**: Atakujący wykorzystują interpreter PowerShell (np. z parametrem `-EncodedCommand` / wariantami linii poleceń) do uruchamiania poleceń lub skryptów w pamięci, utrudniając prostą analizę i omijając podstawowe kontrole.

## Symulacja ataku

Użyto frameworku [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team),
test #15 dla techniki T1059.001.

```powershell
Invoke-AtomicTest T1059.001 -TestNumbers 15
```

Test uruchamia polecenie PowerShell w wariancie z zakodowanym parametrem (`-EncodedCommand` / `Out-ATHPowerShellCommandLineParameter`), wywołując m.in. `whoami.exe` oraz `HOSTNAME.EXE`.

## Co zaobserwowano w Wazuh              

<img width="1907" height="900" alt="01 - powershell exe" src="https://github.com/user-attachments/assets/e2ee801f-a307-4986-9460-ae5053215bd7" />


| Pole | Wartość |
|---|---|
| `agent.name` | `Windows-Victim` |
| `data.win.system.eventID` | `1` |
| `data.win.eventdata.image` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `data.win.eventdata.commandLine` | `"powershell.exe" & {Out-ATHPowerShellCommandLineParameter -CommandLineSwitchType Hyphen -EncodedCommandParamVariation E -Execute -ErrorAction Stop}` |
| `data.win.eventdata.parentCommandLine` | `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"` |
| `Rule.level` | `4` |

Wykrycie nastąpiło na poziomie **Sysmon Event ID 1** (utworzenie procesu), dzięki
przesyłaniu kanału `Microsoft-Windows-Sysmon/Operational` przez agenta Wazuha
do Wazuh Managera i indeksowaniu go w Wazuh Dashboard.

## Inne obserwacje

- Podczas analizy zdarzeń z tego samego okna czasowego w Wazuh Dashboard pojawiły
  się również wywołania `powershell.exe` z poleceniem `secedit /export /cfg`,
  których `data.win.eventdata.parentCommandLine` wskazywał na
  `"C:\Program Files (x86)\ossec-agent\wazuh-agent.exe"`. 
  Są to w pełni legalne procesy pochodzące z modułu **SCA (Security Configuration Assessment)** agenta Wazuh, który w ten sposób weryfikuje lokalne polityki bezpieczeństwa systemu (np. zgodność z benchmarkami CIS). 
  Aby odfiltrować ten szum podczas polowania na zagrożenia, w zapytaniach DQL warto wykluczyć procesy nadrzędne agenta Wazuh:
  `NOT data.win.eventdata.parentImage: *wazuh-agent.exe`

- Analizując zdarzenie **Sysmon Event ID 1** (utworzenie procesu), można zauważyć, że pole `data.win.eventdata.commandLine` nie zawiera ani wywołań `whoami.exe`, ani nawet nieczytelnego ciągu Base64. Widnieje tam wyłącznie wywołanie funkcji frameworka:
  `"powershell.exe" & {Out-ATHPowerShellCommandLineParameter -CommandLineSwitchType Hyphen -EncodedCommandParamVariation E -Execute -ErrorAction Stop}`
  Dzieje się tak, ponieważ **Sysmon Event ID 1 rejestruje jedynie dosłowny sposób uruchomienia procesu**. Test #15 z Atomic Red Team wykorzystuje funkcję `Out-ATHPowerShellCommandLineParameter`, która w pamięci interpretera dynamicznie buduje złośliwe polecenie, a następnie uruchamia je w tej samej sesji (np. poprzez `Invoke-Expression`). 
