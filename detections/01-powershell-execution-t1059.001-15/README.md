# Detekcja #01: PowerShell z zakodowanym poleceniem (T1059.001)

## Technika MITRE ATT&CK

- **ID**: [T1059.001](https://attack.mitre.org/techniques/T1059/001/) (Wazuh dopisał jeszcze [T1047](https://attack.mitre.org/techniques/T1047/), czyli WMI)
- **Taktyka**: Execution
- **O co chodzi**: atakujący często odpalają PowerShella z parametrem `-EncodedCommand` (albo skrótem `-E`), żeby ukryć polecenie w Base64 i utrudnić jego odczytanie.

## Symulacja ataku

Atomic Red Team, test #15 dla T1059.001 (`ATHPowerShellCommandLineParameter -EncodedCommand parameter variations`).

```powershell
Invoke-AtomicTest T1059.001 -TestNumbers 15 -CheckPrereqs
Invoke-AtomicTest T1059.001 -TestNumbers 15 -GetPrereqs
Invoke-AtomicTest T1059.001 -TestNumbers 15
```

Test potrzebuje modułu `AtomicTestHarnesses` (funkcja `Out-ATHPowerShellCommandLineParameter`). Z dokumentacji tej funkcji wynika, że uruchamia ona wygenerowaną komendę przez WMI (`Win32_Process.Create`), dlatego rodzicem procesu z `-E` jest `WmiPrvSE.exe`.

## Co zaobserwowano w Wazuh

Zacząłem od wszystkich procesów PowerShell na maszynie (indeks `wazuh-archives-*`):

```
agent.name:"Windows-Victim" and data.win.system.eventID:1 and data.win.eventdata.image:*powershell.exe
```

<img width="1913" height="909" alt="01 - powershell exe v2" src="https://github.com/user-attachments/assets/e5c5ed66-9ab3-4f59-a69f-1ad8eceaf981" />


Dwa zdarzenia w odstępie ok. 3 sekund:

- **11:03:36**, reguła 92027 (poziom 4): `powershell.exe` z wywołaniem funkcji harnessu, czyli wrapper testu. To ogólny alert, nic nie mówi o zakodowanym poleceniu.
- **11:03:39**, reguła 92071 (poziom 12): `powershell.exe -NoProfile -E <base64>` z rodzicem `WmiPrvSE.exe`. To jest właściwa detekcja.

| Pole | Wartość |
|---|---|
| `agent.name` | `Windows-Victim` |
| `data.win.system.eventID` | `1` (Sysmon, utworzenie procesu) |
| `data.win.eventdata.image` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `data.win.eventdata.commandLine` | `powershell.exe -NoProfile -E VwByAGkAdABlAC0ASABvAHMAdAAgADgANgBhADAAYgAxADIAMgAtAGIAMwBhADMALQA0AGUAZgBkAC0AYgBiADQANwAtAGUAMgAwADUAMABiADkANQAyADkAOAA2AA==` |
| `data.win.eventdata.parentImage` | `C:\Windows\System32\wbem\WmiPrvSE.exe` |
| `rule.id` | `92071` |
| `rule.level` | `12` |
| `rule.description` | `A powershell process created by WMI executed a base64 encoded command` |
| `rule.mitre.id` | `T1047`, `T1059.001` |

Po zdekodowaniu Base64 (UTF-16LE) wychodzi: `Write-Host 86a0b122-b3a3-4efd-bb47-e2050b952986`. To tylko znacznik testowy.


## Sprawdzenie: czy bez WMI też zadziała?

Reguła 92071 wymaga rodzica `WmiPrvSE.exe`, więc to samo polecenie (`Write-Host test` w Base64) odpaliłem jeszcze z konsoli PowerShell i z `cmd.exe`:

```powershell
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Host test'))
powershell.exe -NoProfile -E $enc
cmd /c powershell.exe -NoProfile -E $enc
```

<img width="1911" height="901" alt="test1" src="https://github.com/user-attachments/assets/6c49af81-dbbb-4d4a-a3ed-5e4e9bb6b817" />


| Rodzic procesu z `-E` | Reguła | Poziom |
|---|---|---|
| `WmiPrvSE.exe` | 92071 | 12 |
| `powershell.exe` | 92057 | 12 |
| `cmd.exe` | 92032 | 3 |

Najpierw myślałem, że luka będzie przy `powershell.exe`, ale tam jest wbudowana reguła 92057. Dopiero `cmd.exe` dał tylko alert 92032 (poziom 3, „Suspicious Windows cmd shell execution"). Opis tej reguły mówi o powłoce cmd, a nie o Base64, więc to realna luka.

## Własna reguła 100110

Dopisałem własną regułę w `local_rules.xml`. Jest potomkiem 92032 i szuka `-E`, `-enc` lub `-EncodedCommand` z ciągiem Base64 (min. 16 znaków).

```xml
<group name="sysmon,powershell,">
  <rule id="100110" level="12">
    <if_sid>92032</if_sid>
    <field name="win.eventdata.image" type="pcre2">(?i)\\powershell\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)\s[-/–—]e(nc[a-z]*)?\s+[A-Za-z0-9+/=]{16,}</field>
    <description>PowerShell z zakodowanym poleceniem uruchomiony przez cmd.exe (T1059.001)</description>
    <mitre><id>T1059.001</id></mitre>
  </rule>
</group>
```

Po restarcie managera i powtórzeniu testu (`cmd /c powershell.exe -NoProfile -E <base64>`) Wazuh wygenerował alert 100110 (poziom 12) zamiast 92032 (poziom 3):

<img width="1907" height="902" alt="new rule 02" src="https://github.com/user-attachments/assets/7d2d44f6-7c69-4ec9-a63c-aac51890ef7e" />


Test negatywny (`cmd /c powershell.exe -NoProfile -Command "Write-Host hello"`): reguła 100110 nie zadziałała, pojawił się tylko ogólny alert 92032 (poziom 3).

Ograniczenia:

- Reguła działa tylko wtedy, gdy zdarzenie trafia pod 92032, czyli przy rodzicu `cmd.exe`. Innych rodziców (np. Eksplorator, skrypty `.vbs`) nie testowałem.
- Legalne narzędzia administracyjne też używają `-EncodedCommand`, więc w prawdziwym środowisku trzeba by dodać wyjątki.

## Triage (5W)

- **Who (kto):** `WmiPrvSE.exe` uruchomił `powershell.exe`. Konta jeszcze nie sprawdziłem (pole `data.win.eventdata.user`).
- **What (co):** PowerShell z poleceniem w Base64 (`-E`). Po zdekodowaniu to tylko `Write-Host` ze znacznikiem testowym.
- **When (kiedy):** 11:03:39.
- **Where (gdzie):** `Windows-Victim`.
- **Why (dlaczego):** mój test ART (Atomic Red Team) #15.

**Ocena:** prawdziwe wykrycie, ale to mój test. Zamykam. Gdybym nie wiedział o teście, przekazałbym do L2 (druga linia).

**Do sprawdzenia:** procesy potomne: `data.win.eventdata.parentProcessGuid:"<processGuid z alertu>"`

## Inne obserwacje

- **Pierwszy test niczego nie wykrył.** Polecenie wykonało się bez błędu, a w Wazuh był tylko ogólny alert poziomu 4 dla wrappera. Dopiero `-CheckPrereqs` pokazał brak modułu `AtomicTestHarnesses` który trzeba dodatkowo zaimportować.
- **Defender zablokował część modułu** (`DumpLSASS.ps1`) przy imporcie. Import był częściowy, ale funkcja do testu 15 działała.
- **Test używa `-E`, a nie `-EncodedCommand`.** Reguła szukająca pełnej nazwy parametru by to ominęła.
- **Szum od samego Wazuh.** Agent uruchamia PowerShella z `secedit /export` (moduł SCA), co daje alerty o usuwaniu plików. Wykluczenie `wazuh-agent` w `parentImage` nie wystarczyło, bo dla procesów potomnych rodzicem jest już `powershell.exe`. Pomogło wykluczenie po `parentCommandLine`: `NOT data.win.eventdata.parentCommandLine:*secedit*`.
- **Wildcardy w DQL rozróżniają wielkość liter.** Szukałem `*wmiprvse.exe`, a w danych jest `WmiPrvSE.exe`, więc długo nic nie znajdowałem.
- **Alerty to nie wszystkie zdarzenia.** Indeks `wazuh-alerts-*` ma tylko to, co pasuje do reguły. Żeby zobaczyć wszystko, co dociera do managera, włączyłem na czas testów `logall_json` i indeks `wazuh-archives-*`.

