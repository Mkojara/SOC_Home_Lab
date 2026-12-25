# Detekcja #02 — Modyfikacja rejestru (T1112)

## Technika MITRE ATT&CK

- **ID**: [T1112](https://attack.mitre.org/techniques/T1112/)
- **Taktyka**: Defense Evasion, Persistence
- **Opis techniki**: Atakujący modyfikują rejestr Windows w celu ukrycia konfiguracji,
  usunięcia śladów działania lub utrwalenia dostępu do systemu.

## Symulacja ataku

Użyto frameworku [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team),
test #1 dla techniki T1112.

```powershell
Invoke-AtomicTest T1112 -TestNumbers 1
```

Test modyfikuje wartość `HideFileExt` w kluczu:
`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced`

## Co zaobserwowano w Wazuh

<img width="1910" height="903" alt="test1 - registery" src="https://github.com/user-attachments/assets/d5e3313c-4a88-4634-9a00-44dba9128843" />

| Pole | Wartość |
|---|---|
| `agent.name` | `Windows-Victim` |
| `data.win.eventdata.parentImage` | `C:\Windows\System32\cmd.exe` |
| `data.win.eventdata.image` | `C:\Windows\System32\reg.exe` |
| `data.win.eventdata.parentCommandLine` | `cmd.exe /c reg add ... /v HideFileExt /d 1 /f` |
| `rule.description` | `Value added to registry key has Base64-like pattern` |
| `rule.level` | (`10`) |


Wykrycie nastąpiło na poziomie **Sysmon Event ID 1** (utworzenie procesu), poprzez
zarejestrowanie linii poleceń procesu `reg.exe` uruchomionego przez `cmd.exe`.

## Triage

- **Who :** `cmd.exe` uruchomił `reg.exe`.
- **What :** ustawienie `HideFileExt` na `1`, czyli ukrywanie rozszerzeń plików.
- **When :** godziny nie zapisałem.
- **Where :** `Windows-Victim`.
- **Why :** mój test ART (Atomic Red Team) #1.

**Ocena:** prawdziwa zmiana w rejestrze, ale to mój test. Gdybym nie wiedział o teście, sprawdziłbym, kto ją zrobił.

## Inne obserwacje

Sprawdzono też Sysmon Event ID 13 (RegistryEvent — bezpośrednia zmiana wartości
rejestru) — **nie wygenerował żadnego zdarzenia** dla tej zmiany. Weryfikacja
konfiguracji Sysmona (`sysmon64 -c`) pokazała, że reguła `RegistryEvent` jest
aktywna, ale z ustawieniem `onmatch="exclude"` — czyli loguje wszystkie zmiany
rejestru poza tymi, które pasują do zdefiniowanych wykluczeń.
