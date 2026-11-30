# Napotkane problemy i rozwiązania

## 1. Agent Windows nie łączył się z managerem

**Objaw**: w `ossec.log` błąd `Unable to connect to '[192.168.0.20]:1514/tcp'`.
**Przyczyna**: konfiguracja agenta wskazywała na nieaktualny adres IP managera.
**Rozwiązanie**: poprawiono adres w `ossec.conf`, zrestartowano usługę agenta.

## 2. Dashboard przestał odpowiadać (timeout przy ładowaniu Discover)

**Objaw**: `ERROR: timeout of 20000ms exceeded` przy wczytywaniu index pattern.
**Przyczyna**: dysk systemowy zapełniony w 100% (indeksy OpenSearch zajęły całą
dostępną przestrzeń).
**Rozwiązanie**: usunięto stare indeksy alertów (`wazuh-alerts-*`), zwolniono miejsce.

## 3. Po wyczyszczeniu indeksów Discover nie pokazywał pól `data.win.*`

**Objaw**: w panelu "Available fields" widoczne były tylko pola `data.sca.*`.
**Przyczyna**: metadane index pattern w dashboardzie nie odświeżyły się automatycznie
po usunięciu i ponownym utworzeniu indeksów.
**Rozwiązanie**: Stack Management → Index Patterns → ręczne odświeżenie listy pól
("Refresh field list").
