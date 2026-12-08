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

Test tworzy zadanie `spawn`, które jednorazowo uruchomi `cmd.exe` o 20:10:

```
SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
```


*Rys. 1. Uruchomienie testu (`SUCCESS`) i odczyt zdarzeń 4698 z lokalnego dziennika Security.*

Sprawdzałem tylko moment utworzenia zadania. Nie sprawdzałem, czy zadanie uruchomiło się o 20:10.
Test nie pokazuje utrwalania dostępu (zadanie jest jednorazowe) ani podniesienia uprawnień.

## Co zaobserwowano w Wazuh

### Sysmon Event ID 1 (utworzenie procesu)

<img src="03_-_schtasks_b0cec1.png" alt="Alerty Wazuh dla procesów cmd.exe i schtasks.exe" width="900">

*Rys. 2. Zapytanie `data.win.eventdata.commandLine:*SCHTASKS*`: dwa alerty, po jednym dla `cmd.exe` i `schtasks.exe`.*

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

<img src="03_-_no_auditing_1.png" alt="Audyt Other Object Access Events przed i po włączeniu" width="900">

*Rys. 3. Audyt przed (`No Auditing`) i po włączeniu (`Success and Failure`).*

<img src="brak_luki_1.png" alt="Alert Wazuh dla zdarzenia 4698" width="900">

*Rys. 4. Zapytanie `data.win.system.eventID:4698`: reguła 60228 (poziom 4) "A scheduled task was created", `taskName` = `\spawn`.*

| Pole | Wartość |
|---|---|
| `data.win.system.eventID` | `4698` |
| `data.win.eventdata.taskName` | `\spawn` |
| `rule.id` | `60228` |
| `rule.level` | `4` |
| `rule.description` | `A scheduled task was created` |

## Inne obserwacje

- Zrzuty z Sysmona (Rys. 2) i z zdarzeniem 4698 (Rys. 4) pochodzą z różnych przebiegów testu,
  bo audyt włączyłem dopiero po pierwszym przebiegu.
- Zapytanie `*SCHTASKS*` znajduje zdarzenia z testu, a `*schtasks*` nie. Test wpisuje polecenie
  wielkimi literami, a wildcardy w DQL (Dashboard Query Language) rozróżniają wielkość liter.
- Nie sprawdzano wariantu bez `schtasks.exe` (np. cmdlet `Register-ScheduledTask`)
  ani dziennika `Microsoft-Windows-TaskScheduler/Operational`.
