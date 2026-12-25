# Detekcja #04: Zrzut pamięci LSASS (T1003.001)

## Technika MITRE ATT&CK

- **ID**: [T1003.001](https://attack.mitre.org/techniques/T1003/001/)
- **Taktyka**: Credential Access
- **Opis techniki**: Atakujący kopiują pamięć procesu LSASS (Local Security Authority Subsystem Service),
  który obsługuje logowanie w Windows, żeby wyciągnąć z niej hasła.

## Symulacja ataku

Użyto frameworku [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team),
test #2 ("Dump LSASS.exe Memory using comsvcs.dll") dla techniki T1003.001.

```powershell
Invoke-AtomicTest T1003.001 -TestNumbers 2
```

Microsoft Defender był włączony. Zablokował test i plik zrzutu nie powstał.

## Co zaobserwowano w Wazuh

Po pierwszym uruchomieniu nie widziałem w Wazuh nic o blokadzie. Agent nie zbierał dziennika Defendera,
więc dodałem go w `ossec.conf`:

```xml
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Serwer Wazuh miał też zapełniony dysk, który musiałem powiększyć ([notatki](../../troubleshooting/notes.md)).
Potem powtórzyłem test.

<img width="1910" height="915" alt="wazuh defender" src="https://github.com/user-attachments/assets/03d9827e-f911-4df2-910e-5b3cf27ff7ae" />

*Rys. 1. Zapytanie `data.win.system.eventID:(1116 or 1117)`: wykrycie i reakcja Defendera.*

| Pole | Wykrycie | Reakcja |
|---|---|---|
| `data.win.system.eventID` | `1116` | `1117` |
| `data.win.eventdata.threatName` | `HackTool:PowerShell/Lsassdump.A` | `HackTool:PowerShell/Lsassdump.A` |
| `rule.id` | `62123` | `62124` |
| `rule.level` | `12` | `3` |
| Co to znaczy | Defender wykrył zagrożenie | Defender poddał je kwarantannie |

Sam Event ID (1116, 1117) mówi tylko, że coś się wydarzyło. Nazwę zagrożenia podaje osobne pole
`threatName` w tym samym zdarzeniu.

## Triage

- **Who :** `powershell.exe` z `comsvcs` w poleceniu.
- **What :** próba zrzutu pamięci LSASS (Local Security Authority Subsystem Service). Defender ją zablokował.
- **When :** 20:21:08.
- **Where :** `Windows-Victim`.
- **Why :** mój test ART (Atomic Red Team) #2.

**Ocena:** próba zablokowana i to mój test. Gdybym nie wiedział o teście, przekazałbym do L2 (druga linia) mimo blokady.

## Inne obserwacje

- Zapytanie `data.win.eventdata.commandLine:*comsvcs*` zwróciło 2 alerty z `powershell.exe`,
  w tym jeden z tej samej sekundy co wykrycie Defendera (20:21:08).
- Reguła 92900 (poziom 12, "possible credential dump") alarmowała o dostępie do `lsass.exe` przez
  `MsMpEng.exe` (Defender) i `svchost.exe`. To normalne procesy Windows, więc te alerty wyglądają
  na fałszywe alarmy. W przejrzanych alertach nie było dostępu z `rundll32.exe`, którego używa test.
    
<img width="1901" height="853" alt="Rull 92900" src="https://github.com/user-attachments/assets/2752ee88-0b34-4444-a37c-e9b6b850760a" />

*Rys. 2. Alerty reguły 92900: dostęp do `lsass.exe` przez `MsMpEng.exe` i `svchost.exe`,
zawsze z uprawnieniami `0x101000` (bez prawa odczytu pamięci).*
- Sprawdziłem też, czy test zadziała z wyłączonym Defenderem (`Set-MpPreference -DisableRealtimeMonitoring $true`).
  Nadal nie: LSASS jest chroniony jako proces PPL (Protected Process Light), zablokowany na poziomie UEFI
  (`RunAsPPL = 2` w rejestrze). `rundll32.exe`, nawet jako administrator, nie ma uprawnień do odczytu jego pamięci.
