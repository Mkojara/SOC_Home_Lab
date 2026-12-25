# Home Lab SOC — Wazuh Detection Engineering

Domowy lab SOC (Security Operations Center) zbudowany w celu zdobycia praktycznego doświadczenia w monitorowaniu bezpieczeństwa, analizie logów i inżynierii detekcji (detection engineering) z wykorzystaniem Wazuh SIEM (Security Information and Event Management).

## Architektura

![Architektura labu](docs/architecture.png)

| Komponent | Rola | System |
|---|---|---|
| Wazuh Manager | SIEM — zbiera, analizuje logi, generuje alerty | Ubuntu Server |
| Windows-Victim | Maszyna monitorowana (agent Wazuh + Sysmon) | Windows 11 |
| Kali Linux | Maszyna atakująca (symulacja ataków sieciowych) | Kali Linux |

## Co zostało zrobione

- Wdrożenie Wazuh Manager + Indexer + Dashboard (architektura all-in-one)
- Instalacja i rejestracja agenta Wazuh na Windows 11
- Konfiguracja Sysmon (System Monitor) do zbierania szczegółowej telemetrii procesów
- Symulacja ataków narzędziem Atomic Red Team (testy mapowane na MITRE ATT&CK) oraz atak sieciowy z Kali
- Weryfikacja, które zdarzenia wykrywają wbudowane reguły Wazuh, a gdzie są luki
- Własna reguła detekcji w `local_rules.xml` dla przypadku, którego wbudowane reguły nie oznaczały (patrz #01)


## Scenariusze detekcji

| # | Technika MITRE ATT&CK | Opis | Status | Triage |
|---|---|---|---|---|
| [01](detections/01-powershell-execution-t1059.001-15) | T1059.001 — PowerShell | PowerShell z zakodowanym poleceniem | ✅ | [5W](detections/01-powershell-execution-t1059.001-15/README.md#triage-5w) |
| [02](detections/02-registry-modification-t1112) | T1112 — Modify Registry | Modyfikacja klucza rejestru przez `reg.exe` | ✅ | [5W](detections/02-registry-modification-t1112/README.md#triage-5w) |
| [03](detections/03-scheduled-task-t1053-005) | T1053.005 — Scheduled Task | Utworzenie zaplanowanego zadania (persistence) | ✅ | [5W](detections/03-scheduled-task-t1053-005/README.md#triage-5w) |
| [04](detections/04-credential-dumping-t1003-001) | T1003.001 — LSASS Memory | Próba zrzutu pamięci procesu LSASS | ✅ | [5W](detections/04-credential-dumping-t1003-001/README.md#triage-5w) |
| 05 | T1105 — Ingress Tool Transfer | Pobranie pliku z zewnątrz (C2) | 🔜 | — |
| 06 | T1110 — Brute Force | Atak słownikowy na RDP z Kali (Hydra + rockyou.txt) | 🔜 | — |

## Struktura repozytorium

- `detections/` — scenariusze detekcji (jeden folder = jedna technika)
- `docs/` — diagram architektury
- `troubleshooting/` — notatki z napotkanych problemów

## Napotkane problemy i jak je rozwiązałem

Zobacz [troubleshooting/notes.md](troubleshooting/notes.md) — opis realnych problemów (np. zapełniony dysk, zła konfiguracja agenta, index pattern w dashboardzie) i jak je zdiagnozowałem i naprawiłem.

## Autor

Maciej Kojara
Certyfikaty: CompTIA Network+, CompTIA Security+. Ukończona ścieżka TryHackMe SOC Level 1.
