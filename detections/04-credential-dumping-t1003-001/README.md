# Detekcja #04: Zrzut pamięci LSASS (T1003.001)

## Technika

- **ID** (identyfikator): [T1003.001](https://attack.mitre.org/techniques/T1003/001/)
- **Taktyka**: Credential Access (zdobywanie poświadczeń)
- **O co chodzi**: LSASS (Local Security Authority Subsystem Service) to proces Windows obsługujący logowanie. Atakujący kopiuje jego pamięć, żeby wyciągnąć z niej poświadczenia.

## Jak to zasymulowałem

Atomic Red Team, test #2 ("Dump LSASS.exe Memory using comsvcs.dll"). Używa wbudowanych plików Windows: `rundll32.exe` i `comsvcs.dll`.

```powershell
Invoke-AtomicTest T1003.001 -TestNumbers 2 -ShowDetails
Invoke-AtomicTest T1003.001 -TestNumbers 2 -CheckPrereqs
Invoke-AtomicTest T1003.001 -TestNumbers 2
```

- `-TestNumbers 2`: wybiera test numer 2
- `-ShowDetails`: pokazuje polecenia testu bez uruchamiania
- `-CheckPrereqs`: sprawdza wymagania testu

Polecenie, które test **próbuje** uruchomić (z `-ShowDetails`):

```
C:\Windows\System32\rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump (Get-Process lsass).id $env:TEMP\lsass-comsvcs.dmp full
```

Microsoft Defender był włączony.

## Co się stało

Defender zablokował test, plik zrzutu nie powstał:

```powershell
Test-Path "$env:TEMP\lsass-comsvcs.dmp"   # False
```

- `Test-Path`: sprawdza, czy plik istnieje
- `$env:TEMP`: mój folder plików tymczasowych

## Co zobaczyłem w Wazuh

```
agent.name:"Windows-Victim" and data.win.system.eventID:(1116 or 1117)
```

<img width="1910" height="915" alt="wazuh defender" src="https://github.com/user-attachments/assets/03d9827e-f911-4df2-910e-5b3cf27ff7ae" />

| Czas | Event ID | Zagrożenie | `rule.id` | `rule.level` | Znaczenie |
|---|---|---|---|---|---|
| 20:21:08 | 1116 | `HackTool:PowerShell/Lsassdump.A` | 62123 | 12 | Defender wykrył zagrożenie |
| 20:21:42 | 1117 | `HackTool:PowerShell/Lsassdump.A` | 62124 | 3 | Defender wykonał akcję (kwarantanna) |

Wykrycie pochodzi z AMSI (Antimalware Scan Interface), który sprawdza skrypty przed uruchomieniem.

**Wniosek:** wystarczyły wbudowane reguły Wazuh, ale dopiero po dodaniu dziennika Defendera do agenta. Alert 62124 ma niski poziom, więc trzeba go czytać razem z 62123.

## Triage (jak analityk L1, czyli pierwszej linii)

| Pytanie | Odpowiedź |
|---|---|
| Co wywołało alert? | Reguła 62123 (poziom 12), zdarzenie Defendera 1116 |
| Prawdziwe wykrycie? | Tak (true positive), z mojego testu |
| Czy atak się udał? | Nie: zablokowany, brak pliku zrzutu |
| Jak poważne? | Wysokie, bo celem były poświadczenia |
| Co dalej? | Eskalacja; sprawdzić użytkownika, drzewo procesów i czy to samo wystąpiło na innych maszynach |

## Konfiguracja potrzebna do tego scenariusza

1. **Sysmon (System Monitor).** Oryginalna konfiguracja miała pustą sekcję `ProcessAccess` (Event ID 10). Dodałem do jej kopii regułę dla `lsass.exe` i wczytałem ją:
   ```powershell
   sysmon64 -c C:\SysmonConfig\merged.xml
   ```
   - `-c <plik>`: zastępuje bieżącą konfigurację tym plikiem
2. **Agent Wazuh.** Dodałem do `ossec.conf` dziennik `Microsoft-Windows-Windows Defender/Operational`:
   ```xml
   <localfile>
     <location>Microsoft-Windows-Windows Defender/Operational</location>
     <log_format>eventchannel</log_format>
   </localfile>
   ```

## Czego nie sprawdziłem

- Czy Sysmon zapisał proces z `comsvcs` w poleceniu. Przypuszczam, że nie, bo AMSI zablokował skrypt. Sprawdzenie: `agent.name:"Windows-Victim" and data.win.eventdata.commandLine:*comsvcs*`
- Czy zdarzenia Event ID 10 dla LSASS docierają do Wazuh. Sprawdzenie: `data.win.system.eventID:10 and data.win.eventdata.targetImage:*lsass.exe`
- Co zostałoby wykryte, gdyby zrzut się udał. Nie wyłączałem Defendera.

Problemy z tego scenariusza opisałem w [notatkach](../../troubleshooting/notes.md).
