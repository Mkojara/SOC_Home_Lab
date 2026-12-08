# Detekcja #03 — Zadanie harmonogramu (T1053.005)

## Technika MITRE ATT&CK

- **ID**: [T1053.005](https://attack.mitre.org/techniques/T1053/005/)
- **Taktyka**: Execution, Persistence, Privilege Escalation
- **Opis techniki**: Atakujący tworzą zadania w Harmonogramie zadań Windows (Task Scheduler),
  żeby uruchomić program w wybranym momencie, utrwalić dostęp do systemu albo
  uruchomić kod z wyższymi uprawnieniami.

## Symulacja ataku

Użyto frameworku [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team),
test #2 ("Scheduled task Local") dla techniki T1053.005. Najpierw sprawdziłem, co dokładnie wykona test:

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 2 -ShowDetails
```

- `-TestNumbers 2` wybiera test numer 2.
- `-ShowDetails` tylko wyświetla polecenie ataku i polecenie sprzątające, niczego nie uruchamia.

Potem uruchomiłem test:

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 2
```

Test tworzy zadanie `spawn`, które jednorazowo uruchomi `cmd.exe` o godzinie 20:10.
Polecenie z testu (uruchamiane przez `cmd.exe`):

```
SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
```

| Element | Znaczenie |
|---|---|
| `SCHTASKS` | narzędzie wiersza poleceń do obsługi Harmonogramu zadań |
| `/Create` | utwórz nowe zadanie |
| `/SC ONCE` | typ harmonogramu (Schedule type): jednorazowo |
| `/TN spawn` | nazwa zadania (Task Name) |
| `/TR C:\windows\system32\cmd.exe` | co uruchomić (Task Run) |
| `/ST 20:10` | godzina startu (Start Time) |

Test nie wymaga podniesionych uprawnień (`ElevationRequired: False`). Po zebraniu danych usunąłem zadanie poleceniem sprzątającym:

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 2 -Cleanup
```

- `-Cleanup` usuwa zadanie `spawn`, żeby nie zostało w systemie.

Sprawdzałem tylko moment **utworzenia** zadania. Nie sprawdzałem, czy zadanie
uruchomiło się o 20:10.

## Przygotowanie telemetrii

Zdarzenie Security Event ID 4698 ("utworzono zadanie harmonogramu") powstaje tylko
wtedy, gdy włączony jest audyt podkategorii "Other Object Access Events". U mnie
był wyłączony (`No Auditing`), więc włączyłem go:

```powershell
auditpol /get /subcategory:"Other Object Access Events"
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
```

- `auditpol` to narzędzie do zarządzania zasadami audytu.
- `/get` odczytuje ustawienie, `/set` je zmienia.
- `/subcategory:"..."` wskazuje podkategorię audytu.
- `/success:enable` i `/failure:enable` włączają zapis operacji udanych i nieudanych.

<img src="03_-_no_auditing.png" alt="Audyt przed i po włączeniu" width="900">

Pierwszy przebieg testu wykonałem przed włączeniem audytu, więc w Wazuh nie ma z niego zdarzenia 4698.
Zdarzenia 4698 pochodzą z późniejszych przebiegów (około 14:27 i 14:29).

<img src="03_-_invoke_po_aduycji.png" alt="Test i zdarzenia 4698 w lokalnym dzienniku Security" width="900">

## Co zaobserwowano w Wazuh

### Sysmon Event ID 1 (utworzenie procesu)

Zapytanie w Dashboardzie: `data.win.eventdata.commandLine:*SCHTASKS*`

<img src="03_-_schtasks_1.png" alt="Alerty Sysmon dla schtasks" width="900">

| Pole | Proces `cmd.exe` | Proces `schtasks.exe` |
|---|---|---|
| `agent.name` | `Windows-Victim` | `Windows-Victim` |
| `data.win.eventdata.parentImage` | `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` | `C:\Windows\SysWOW64\cmd.exe` |
| `data.win.eventdata.image` | `C:\Windows\SysWOW64\cmd.exe` | `C:\Windows\SysWOW64\schtasks.exe` |
| `data.win.eventdata.commandLine` | `"cmd.exe" /c SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10` | `SCHTASKS  /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10` |
| `rule.id` | `92004` | `92032` |
| `rule.level` | `4` | `3` |
| `rule.description` | `Powershell process spawned Windows command shell instance` | `Suspicious Windows cmd shell execution` |

Łańcuch procesów: `powershell.exe` → `cmd.exe /c SCHTASKS /Create ...` → `schtasks.exe /Create ...`.

### Security Event ID 4698 (utworzenie zadania)

Zapytanie w Dashboardzie: `data.win.system.eventID:4698`

<img src="brak_luki.png" alt="Alert 4698 w Wazuh" width="900">

| Pole | Wartość |
|---|---|
| `data.win.system.eventID` | `4698` |
| `data.win.eventdata.taskName` | `\spawn` |
| `rule.id` | `60228` |
| `rule.level` | `4` |
| `rule.description` | `A scheduled task was created` |

### Podsumowanie źródeł

| Źródło | Reguła | Poziom |
|---|---|---|
| Sysmon Event ID 1 (`cmd.exe`) | 92004 | 4 |
| Sysmon Event ID 1 (`schtasks.exe`) | 92032 | 3 |
| Security Event ID 4698 | 60228 | 4 |

Reguły 92004 i 92032 są ogólne: z opisów wynika, że mówią o uruchomieniu powłoki,
a nie o tworzeniu zadania. Zadanie opisuje dopiero reguła 60228, ale tylko dzięki
włączonemu audytowi.

## Inne obserwacje

- Zapytanie `*SCHTASKS*` znajduje zdarzenia z testu, a `*schtasks*` nie. Test wpisuje polecenie
  wielkimi literami, a wildcardy w DQL (Dashboard Query Language) rozróżniają wielkość liter.
- Czas w Dashboardzie jest lokalny, a Sysmon zapisuje czas w UTC (Coordinated Universal Time),
  więc występuje różnica jednej godziny.
- Zdarzenie 4698 nie było widoczne w lokalnym dzienniku, gdy odczytałem je zaraz po teście.
  Pojawiło się przy kolejnym odczycie. Powodu nie sprawdzałem.

## Czego nie sprawdzono

- Wariantu bez `schtasks.exe` (np. test #4, cmdlet `Register-ScheduledTask`). Nie wiem, jakie alerty by wywołał.
- Dziennika `Microsoft-Windows-TaskScheduler/Operational`.
- Uruchomienia zadania o 20:10.
