# Napotkane problemy i rozwiązania

## 1. Agent Windows nie łączył się z managerem

- **Objaw**: w `ossec.log` błąd `Unable to connect to '[192.168.0.20]:1514/tcp'`.
- **Przyczyna**: konfiguracja agenta wskazywała na nieaktualny adres IP managera.
- **Rozwiązanie**: poprawiono adres w `ossec.conf`, zrestartowano usługę agenta.

## 2. Dashboard przestał odpowiadać (timeout przy ładowaniu Discover)

- **Objaw**: `ERROR: timeout of 20000ms exceeded` przy wczytywaniu index pattern.
- **Przyczyna**: dysk systemowy zapełniony w 100% (indeksy OpenSearch zajęły całą dostępną przestrzeń).
- **Rozwiązanie**: usunięto stare indeksy alertów (`wazuh-alerts-*`), zwolniono miejsce.

## 3. Po wyczyszczeniu indeksów Discover nie pokazywał pól `data.win.*`

- **Objaw**: w panelu "Available fields" widoczne były tylko pola `data.sca.*`.
- **Przyczyna**: metadane index pattern w dashboardzie nie odświeżyły się automatycznie po usunięciu i ponownym utworzeniu indeksów.
- **Rozwiązanie**: Stack Management → Index Patterns → ręczne odświeżenie listy pól ("Refresh field list").

## 4. Test Atomic Red Team wykonał się bez błędu, ale w Wazuh nie było właściwego zdarzenia (#01)

- **Objaw**: `Invoke-AtomicTest T1059.001 -TestNumbers 15` zakończył się bez komunikatu o błędzie, a w Wazuh pojawił się tylko ogólny alert poziomu 4 dla procesu wrappera. Brakowało procesu `powershell.exe -E <base64>`.
- **Przyczyna**: brak modułu `AtomicTestHarnesses`. `-CheckPrereqs` zgłosił niespełnione wymagania, a `Get-Command Out-ATHPowerShellCommandLineParameter` nie znajdował funkcji.
- **Rozwiązanie**: `Invoke-AtomicTest T1059.001 -TestNumbers 15 -GetPrereqs`. Od tej pory każdy test zaczyna się od `-CheckPrereqs`, bo brak błędu nie dowodzi, że test faktycznie się wykonał.

## 5. Defender zablokował część modułu AtomicTestHarnesses (#01)

- **Objaw**: przy `Import-Module AtomicTestHarnesses` komunikat "This script contains malicious content and has been blocked by your antivirus software" dla `T1003.001_DumpLSASS\DumpLSASS.ps1`.
- **Przyczyna**: Windows Defender uznał jeden z plików modułu (harness do zrzutu LSASS) za złośliwy.
- **Rozwiązanie**: import był częściowy, ale funkcja potrzebna do testu #15 działała, więc nie były potrzebne dodatkowe kroki. Przy scenariuszu z LSASS (#04) należy się spodziewać blokad. Ewentualne wykluczenia tylko na maszynie labowej i z opisem w README.

## 6. Zapytanie w Discover nie znajdowało istniejącego zdarzenia (#01)

- **Objaw**: zapytanie z `data.win.eventdata.parentImage:*wmiprvse.exe` nie zwracało wyników, mimo że zdarzenie było zalogowane przez Sysmon na Windowsie.
- **Przyczyna**: wildcardy w DQL rozróżniają wielkość liter, a w danych jest `WmiPrvSE.exe`.
- **Rozwiązanie**: zapytania z dokładną pisownią z danych albo wyszukiwanie po `rule.id` lub unikalnym fragmencie polecenia (np. ciągu Base64). Dodatkowo dashboard pokazuje czas lokalny, a `utcTime` w zdarzeniu jest w UTC (różnica godziny), więc zakres czasu warto ustawiać szerzej.

## 7. Podgląd wszystkich zdarzeń, a nie tylko alertów (#01)

- **Objaw**: w `wazuh-alerts-*` widać tylko zdarzenia, które pasują do reguły, więc nie dało się sprawdzić, czy zdarzenia bez alertu w ogóle docierają do managera.
- **Przyczyna**: indeks alertów zawiera wyłącznie zdarzenia dopasowane do reguły.
- **Rozwiązanie**: w `/var/ossec/etc/ossec.conf` (sekcja `<global>`) ustawiono `<logall_json>yes</logall_json>`, zrestartowano `wazuh-manager` i utworzono index pattern `wazuh-archives-*` (pole czasu `timestamp`). Archiwa szybko rosną, więc po testach wraca się do `no`.

