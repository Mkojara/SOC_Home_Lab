# Detekcja #03 — Zadanie harmonogramu (T1053.005)

## Technika MITRE ATT&CK

- **ID**: [T1053.005](https://attack.mitre.org/techniques/T1053/005/)
- **Taktyka**: Execution, Persistence, Privilege Escalation
- **Opis techniki**: Atakujący tworzą zadania w Harmonogramie zadań Windows (Task Scheduler),
  żeby uruchomić program w wybranym momencie, utrwalić dostęp do systemu
  albo uruchomić kod z wyższymi uprawnieniami.

## Symulacja ataku

Użyto frameworku [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team),
test #2 ("Scheduled task Local") dla techniki T1053.005.

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 2
```
Test tworzy zadanie `spawn`, które jednorazowo uruchomi `cmd.exe` o 20:10

## Co zaobserwowano w Wazuh

### Sysmon Event ID 1 (utworzenie procesu)

<img src="03_-_schtasks_b0cec1.png" alt="Alerty Wazuh dla procesów cmd.exe i schtasks.exe" width="900">

*Rys. 1. Zapytanie `data.win.eventdata.commandLine:*SCHTASKS*`: dwa alerty, po jednym dla `cmd.exe` i `schtasks.exe`.*

| Pole | Proces `cmd.exe` | Proces `schtasks.exe` |
|---|---|---|
| `data.win.eventdata.parentImage` | `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` | `C:\Windows\SysWOW64\cmd.exe` |
| `data.win.eventdata.image` | `C:\Windows\SysWOW64\cmd.exe` | `C:\Windows\SysWOW64\schtasks.exe` |
| `data.win.eventdata.commandLine` | `"cmd.exe" /c SCHTASKS /Create ...` | `SCHTASKS /Create ...` |
| `rule.id` | `92004` | `92032` |
| `rule.level` | `4` | `3` |
| `rule.description` | `Powershell process spawned Windows command shell instance` | `Suspicious Windows cmd shell execution` |

Łańcuch procesów: `powershell.exe` → `cmd.exe /c SCHTASKS /Create ...` → `schtasks.exe /Create ...`.
Reguły 92004 i 92032 są ogólne: z opisów wynika, że mówią o uruchomieniu powłoki, a nie o tworzeniu zadania.

### Security Event ID 4698 (utworzenie zadania)

Zdarzenie 4698 powstaje tylko wtedy, gdy włączony jest audyt podkategorii
"Other Object Access Events". U mnie był wyłączony (`No Auditing`), więc go włączyłem:

```powershell
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
```

- `auditpol /set` — zmienia zasadę audytu
- `/subcategory:"..."` — podkategoria audytu
- `/success:enable`, `/failure:enable` — zapisuj operacje udane i nieudane

<img width="937" height="511" alt="03 - no auditing" src="https://github.com/user-attachments/assets/4aed99e1-5ba9-4129-bfde-af4938ba478e" />

*Rys. 2. Audyt przed (`No Auditing`) i po włączeniu (`Success and Failure`).*

Po włączeniu audytu powtórzyłem test. Zdarzenia 4698 są widoczne w lokalnym dzienniku Security:

<img width="940" height="510" alt="03 - invoke po aduycji" src="https://github.com/user-attachments/assets/0ba9d6a9-dd84-4f56-aa9e-b6d823d90062" />

*Rys. 3. Uruchomienie testu (`SUCCESS`) i odczyt zdarzeń 4698 z lokalnego dziennika Security (dwa przebiegi testu).*

To samo zdarzenie w Wazuh:

<img width="1915" height="901" alt="brak luki" src="https://github.com/user-attachments/assets/d358fd54-1fcf-42cf-bd2e-d7f543fa95ee" />

*Rys. 4. Zapytanie `data.win.system.eventID:4698`: reguła 60228 (poziom 4) "A scheduled task was created", `taskName` = `\spawn`.*

| Pole | Wartość |
|---|---|
| `data.win.system.eventID` | `4698` |
| `data.win.eventdata.taskName` | `\spawn` |
| `rule.id` | `60228` |
| `rule.level` | `4` |
| `rule.description` | `A scheduled task was created` |

## Inne obserwacje

- Zrzut z Sysmona (Rys. 1) pochodzi z pierwszego przebiegu testu, a zrzuty ze zdarzeniem 4698
  (Rys. 3 i 4) z późniejszych, bo audyt włączyłem dopiero po pierwszym przebiegu.
- Zapytanie `*SCHTASKS*` znajduje zdarzenia z testu, a `*schtasks*` nie. Test wpisuje polecenie
  wielkimi literami, a wildcardy w DQL (Dashboard Query Language) rozróżniają wielkość liter.
- Nie sprawdzano wariantu bez `schtasks.exe` (np. cmdlet `Register-ScheduledTask`)
  ani dziennika `Microsoft-Windows-TaskScheduler/Operational`.
