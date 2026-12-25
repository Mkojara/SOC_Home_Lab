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

Test tworzy zadanie `spawn`, które jednorazowo uruchomi `cmd.exe` o 20:10.

## Co zaobserwowano w Wazuh

### Sysmon Event ID 1 (utworzenie procesu)

<img width="1913" height="908" alt="03 - schtasks" src="https://github.com/user-attachments/assets/ffbdf857-550b-4b5f-b8a8-3c103f6fb1d1" />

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

<img width="937" height="511" alt="03 - no auditing" src="https://github.com/user-attachments/assets/0632a814-8fcd-46f7-b778-e417dab23958" />

*Rys. 2. Audyt przed (`No Auditing`) i po włączeniu (`Success and Failure`).*

Po włączeniu audytu uruchomiłem polecenie sprzątające `Cleanup` i powtórzyłem test. Zdarzenia 4698 są widoczne w lokalnym dzienniku Security:

<img width="941" height="507" alt="03 - invoke po aduycji v2" src="https://github.com/user-attachments/assets/2e3398cb-698a-4084-9126-f3752f44e0d7" />

*Rys. 3. Uruchomienie testu (`SUCCESS`) i odczyt zdarzenia 4698 z lokalnego dziennika Security (tylko zdarzenia od startu testu).*

To samo zdarzenie w Wazuh:

<img width="1918" height="908" alt="brak luki v2" src="https://github.com/user-attachments/assets/29da24e6-cc0f-4348-b2a1-6a686f3f6790" />

*Rys. 4. Zapytanie `data.win.system.eventID:4698`: reguła 60228 (poziom 4) "A scheduled task was created", `taskName` = `\spawn`.*

| Pole | Wartość |
|---|---|
| `data.win.system.eventID` | `4698` |
| `data.win.eventdata.taskName` | `\spawn` |
| `rule.id` | `60228` |
| `rule.level` | `4` |
| `rule.description` | `A scheduled task was created` |

## Triage

- **Who :** `powershell.exe` → `cmd.exe` → `schtasks.exe`.
- **What :** utworzenie zadania `\spawn`, które ma uruchomić `cmd.exe`.
- **When :** godziny utworzenia nie zapisałem (zadanie ustawione na 20:10).
- **Where :** `Windows-Victim`.
- **Why :** mój test ART (Atomic Red Team) #2.

**Ocena:** prawdziwe wykrycie, ale to mój test. Gdybym nie wiedział o teście, przekazałbym do L2 (druga linia).

## Inne obserwacje

- Zrzut z Sysmona (Rys. 1) pochodzi z pierwszego przebiegu testu, a zrzuty ze zdarzeniem 4698
  (Rys. 3 i 4) z późniejszego przebiegu, bo audyt włączyłem dopiero po pierwszym przebiegu.
- Ostatni przebieg wykonałem po godzinie 20:10, więc `schtasks` wypisał ostrzeżenie, że zadanie
  może się nie uruchomić (godzina startu jest wcześniejsza niż bieżący czas). To nie wpływa na
  tworzenie zadania ani na zdarzenie 4698.
- Zapytanie `*SCHTASKS*` znajduje zdarzenia z testu, a `*schtasks*` nie. Test wpisuje polecenie
  wielkimi literami, a wildcardy w DQL (Dashboard Query Language) rozróżniają wielkość liter.
