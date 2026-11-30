# Home Lab SOC — Wazuh Detection Engineering

Domowy lab SOC (Security Operations Center) zbudowany w celu zdobycia praktycznego
doświadczenia w monitorowaniu bezpieczeństwa, analizie logów i inżynierii detekcji
(detection engineering) z wykorzystaniem Wazuh SIEM (Security Information and
Event Management).

## Architektura

![Architektura labu](docs/architecture.png)

| Komponent | Rola | System |
|---|---|---|
| Wazuh Manager | SIEM — zbiera, analizuje logi, generuje alerty | Ubuntu Server |
| Windows-Victim | Maszyna monitorowana (agent Wazuh + Sysmon) | Windows 11 |
| Kali Linux | Maszyna atakująca (symulacja ataków) | Kali Linux |

## Co zostało zrobione

- Wdrożenie Wazuh Manager + Indexer + Dashboard (architektura all-in-one)
- Instalacja i rejestracja agenta Wazuh na Windows 11
- Konfiguracja Sysmon (System Monitor) do zbierania szczegółowej telemetrii procesów
- Symulacja ataków narzędziem Atomic Red Team (testy mapowane na MITRE ATT&CK)
- Dokumentacja każdego przypadku wykrycia w formacie: atak → oczekiwany efekt → co zaobserwowano → wnioski

## Scenariusze detekcji

| # | Technika MITRE ATT&CK | Opis | Status |
|---|---|---|---|
| [01](detections/01-rdp-bruteforce) | T1110 — Brute Force | Atak słownikowy na RDP z Kali (Hydra + rockyou.txt) | ✅ |
| [02](detections/02-registry-modification-t1112) | T1112 — Modify Registry | Modyfikacja klucza rejestru przez `reg.exe` | ✅ |
| [03](detections/03-scheduled-task-t1053-005) | T1053.005 — Scheduled Task | Utworzenie zaplanowanego zadania (persistence) | 🔜 |
| [04](detections/04-credential-dumping-t1003-001) | T1003.001 — LSASS Memory | Próba zrzutu pamięci procesu LSASS | 🔜 |
| [05](detections/05-ingress-tool-transfer-t1105) | T1105 — Ingress Tool Transfer | Pobranie pliku z zewnątrz (C2) | 🔜 |

## Napotkane problemy i jak je rozwiązałem

Zobacz [troubleshooting/notes.md](troubleshooting/notes.md) — opis realnych problemów
(np. zapełniony dysk, zła konfiguracja agenta, index pattern w dashboardzie) i jak je
zdiagnozowałem i naprawiłem.

## Autor

Maciej — kandydat na stanowisko SOC Analyst L1.
Certyfikaty: CompTIA Network+, CompTIA Security+. Ukończona ścieżka TryHackMe SOC Level 1.
