# AGENTS.md

## Bezpieczny kod — zasady obowiązkowe (kanon: ~/.claude/templates/bezpieczny-kod, nie edytuj tu)



Każda zmiana przechodzi skaner sekretów przy zapisie i przy wysyłce; przy scaleniu dochodzą skanery podatnych bibliotek i wzorców błędów (wdrażane etapami, rama testów bezpieczeństwa). Pisz tak, żeby nic nie zatrzymały.

## 1. Sekrety
- Nigdy w kodzie, testach, komentarzach, przykładach ani logach. Tylko zmienne środowiskowe / plik env (uprawnienia 600) / menedżer sekretów.
- Klucz w nagłówku (`Authorization`, `x-api-key`), nie w adresie URL (`?key=` wycieka do logów).
- W testach i przykładach używaj atrap z jawnym znacznikiem w wartości (`test`, `atrapa`, `example`), np. `"test-token-atrapa"` — inaczej skaner sekretów zatrzyma zapis.
- Hasła użytkowników: tylko skrót (argon2 / bcrypt / pbkdf2). Porównanie tokenów i skrótów stałoczasowe (`hmac.compare_digest`, `crypto.timingSafeEqual`), nigdy `==`.

## 2. Odmawiaj przy braku (fail-closed)
- Brak wymaganego sekretu lub konfiguracji → błąd przy starcie, nie cichy fallback.
- Sprawdzanie dostępu zawsze, bez warunku typu `if TOKEN:`. Pusty token lub hasło nigdy nie przechodzi.

## 3. Dane z zewnątrz (żądanie, plik, mail, odpowiedź modelu AI)
- Ścieżki: spłaszcz i sprawdź, że wynik leży w katalogu bazowym (łap `..`, ścieżki absolutne, bajt zerowy, dowiązania).
- SQL tylko z parametrami; polecenia systemowe bez powłoki i bez sklejania tekstu; HTML z ucieczką znaków (bez `innerHTML`/`dangerouslySetInnerHTML` na danych z zewnątrz); adresy w `href` tylko `https?:`.
- Waliduj typ, długość i zakres u źródła.

## 4. Sieć i wystawienie
- Usługa domyślnie nasłuchuje na `127.0.0.1`; publicznie tylko przez reverse proxy z uwierzytelnieniem. Docker: port na `127.0.0.1:`.
- Webhooki: weryfikuj podpis lub token.
- OAuth: lista dozwolonych adresów powrotu (dokładne dopasowanie) + PKCE obowiązkowe.
- W produkcji wyłącz lub zamknij dokumentację API i tryby debugowania.

## 5. Błędy i logi
- Do klienta ogólny komunikat; szczegóły (`str(e)`, ślady stosu) tylko do logu.
- W logach maskuj sekrety i dane osobowe.

## 6. Zależności
- Nie dodawaj biblioteki bez potrzeby; wybieraj utrzymywane, w przypiętej wersji, z pliku blokady.
- Nie kopiuj kodu ani skryptów instalacyjnych z nieznanych źródeł (`curl | sh`).

## 7. Raportowanie
- Gdy widzisz podatność obok swojego zadania — nie naprawiaj po cichu poza zakresem; wypisz ją w raporcie końcowym (plik, linia, czego dotyczy).
- Naprawiając wzorzec podatności, sprawdź cały moduł pod kątem tego samego wzorca.
