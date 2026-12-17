# PanelDomu

Panel domu na starego tableta: rzut parteru i piętra, dotykasz urządzenia na rzucie i sterujesz nim.
ESP32 (docelowo ESP32-C3 Super Mini) serwuje stronę dla tabletu i rozmawia z chmurą Tuya (Tuya Cloud OpenAPI).

*Przygotował Okty.*

## Co jest na rzucie
Rolety (kuchnia, salon środek, salon prawa), brama garażowa ze stanem z czujnika, drzwi wejściowe (inching),
wideodomofon, temperatura i wilgotność (salon, garaż, sypialnia, biuro), podlewanie (10/20/30 min),
światło schody (na obu piętrach), światło i LED w garażu, wentylatory (garaż, sypialnia), obecność w garażu,
ruch i światło w garderobie.

## Pierwsze uruchomienie
1. Wydanie powstaje samo po każdej zmianie w `main` (numer z pliku `VERSION`).
2. Z wydania pobierz `paneldomu-esp32c3-pelny.bin` i wgraj go pod adres **0x0**
   (np. https://espressif.github.io/esptool-js/ w Chrome na komputerze, płytka przez USB).
3. ESP32 wystawi sieć **PanelDomu** (hasło `paneldomu`). Połącz się i otwórz `192.168.4.1/setup`.
4. Wpisz Wi-Fi, a po restarcie w ustawieniach (`http://paneldomu.local/setup` albo IP z routera)
   wpisz **Access ID** i **Access Secret** projektu z platform.tuya.com (projekt „Fusion”, Central Europe).
5. Na tablecie otwórz `http://<IP ESP32>/` na pełnym ekranie (np. Fully Kiosk Browser).

## Aktualizacje
Ustawienia → Aktualizacja z GitHuba → Sprawdź / Zainstaluj. ESP32 pobiera plik `paneldomu-esp32c3.bin`
z najnowszego wydania.

## Limit Tuya
Darmowy plan IoT Core: ok. 26 000 zapytań w miesiącu. Panel odpytuje chmurę jednym zapytaniem o wszystkie
urządzenia co 150 s w dzień i co 600 s w nocy, a dodatkowo zaraz po każdym sterowaniu. Licznik jest w ustawieniach.

## Ograniczenia
- Dzwonek domofonu: przy odpytywaniu co kilka minut ESP32 nie wykryje dzwonienia na bieżąco
  (to wymaga powiadomień push z Tuya). Przycisk „Otwórz” w domofonie otwiera drzwi wejściowe.
