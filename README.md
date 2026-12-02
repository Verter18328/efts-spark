# EFTS

EFTS (Encrypted File Transfer System) to desktopowy klient transferu plików. Transport idzie protokołem SFTP. Poufność i integralność treści zapewnia własny kontener: AES-256-CTR, HMAC-SHA256 i PBKDF2-HMAC-SHA256. Hasło kontenera jest uzgadniane poza sesją SSH. Serwer SFTP nie odszyfrowuje plików.

## Uruchomienie na Windowsie

Archiwum `dist/EFTS-windows.zip` zawiera folder `EFTS` z `efts.exe` i bibliotekami DLL. Rozpakuj je na 64-bitowym Windowsie i uruchom `efts.exe`. Pliki DLL muszą zostać obok programu. Kompilator nie jest potrzebny.

Program jest zlinkowany dynamicznie z Qt 6 (LGPL), libssh (LGPL) i mbed TLS (Apache-2.0). Opis składu jest w `LICENCJE.txt` wewnątrz archiwum.

Dane programu lądują w `%APPDATA%\EFTS\`: dziennik `efts.log` i plik `known_hosts`.

Okno ma dwa panele. Połącz się hasłem SSH, potem:

- „Wyślij” i „Pobierz” przenoszą jeden plik bez szyfrowania treści.
- „Wyślij jako kontener” szyfruje plik i wysyła kontener `.efts`.
- „Zaszyfruj” i „Odszyfruj” działają lokalnie, bez sesji. Odszyfrowanie zapisuje plik pod nazwą z nagłówka i nie nadpisuje istniejącego.
- „Anuluj” przerywa trwającą operację. Okno w tym czasie pozostaje aktywne.

Procedura obrony jest w [docs/demonstracja.md](docs/demonstracja.md). Układ bajtów kontenera jest w [docs/format.md](docs/format.md).

## Testy silnika

Testy wektorów NIST/RFC budują się natywnie i nie potrzebują Qt:

```bash
cmake -S . -B build -G Ninja -DCMAKE_CXX_COMPILER=g++
cmake --build build
ctest --test-dir build --output-on-failure
```
