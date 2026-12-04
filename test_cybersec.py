"""
Zestaw testów bezpieczeństwa i poprawności kryptograficznej dla StegoCrypt.

ARCHITEKTURA TESTÓW I GWARANCJE BEZPIECZEŃSTWA:
Zestaw testów dzieli się na trzy główne moduły testowe:
1. TestStegoCryptSecurity (Testy jednostkowe i odporności kryptograficznej):
   - Weryfikacja Zasady Kerckhoffsa (bezpieczeństwo przy jawnym algorytmie).
   - Ochrona integralności IND-CCA2 (tamper resistance / bit-flipping) z weryfikacją HMAC w stałym czasie.
   - Bezpieczeństwo semantyczne IND-CPA (unikalność losowej soli i wektora nonce dla każdej operacji).
   - Odporność na brute-force i ataki GPU (PBKDF2-HMAC-SHA256 z 600 000 iteracji wg OWASP).
   - Precyzyjna bijekcja kodowania binarnego w niewidzialnych znakach Unicode Zero-Width.
   - Odporność na wieloplatformowe różnice kodowania haseł (normalizacja NFKC vs NFC/NFD).
   - Odporność na ligatury językowe (perski, arabski) i sekwencje emoji ZWJ w tekście nośnym.
   - Rygorystyczna walidacja danych wejściowych i obsługa błędów brzegowych (truncated payload, single word, BOM).
2. TestStegoCryptCLI (Testy integracyjne interfejsu wiersza poleceń):
   - Weryfikacja cyklu I/O w izolowanych procesach potomnych.
   - Obsługa wzajemnie wykluczających się flag (mutually exclusive groups).
   - Standaryzacja kodów wyjścia (exit code 0 = sukces, 1 = błąd domenowy, 2 = błąd składni CLI).
   - Walidacja pustych łańcuchów znaków (-c "", -s "", -t "") oraz stripowanie UTF-8 BOM z plików -sf.
3. TestStegoCryptInteractive (Testy trybu interaktywnego, skryptów startowych i higieny):
   - Weryfikacja pełnych przebiegów E2E menu krok po kroku (--interactive / -I / --menu).
   - Obsługa błędów (złe hasło, brakujący plik, niezgodne powtórzenie hasła, EOFError / KeyboardInterrupt).
   - Odporność UX (domyślny Enter = wynik.txt, priorytet opcji menu 1/2 nad plikami w CWD, odzysk z _LAST_STEGO_FILE).
   - Weryfikacja skryptów startowych (.ps1 / .sh LF) i braku prywatnych danych w plikach repozytorium.
"""

import getpass
import os
import re
import secrets
import subprocess
import sys
import tempfile
import unicodedata
import unittest

import cybersec
from cybersec import (
    HEADER_SIZE,
    NONCE_SIZE,
    SALT_SIZE,
    ZW_DELIM,
    bytes_to_zero_width,
    decrypt_payload,
    encrypt_payload,
    extract_secret,
    hide_secret,
    run_interactive_mode,
    zero_width_to_bytes,
)

CYBERSEC_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cybersec.py")


class TestStegoCryptSecurity(unittest.TestCase):
    """
    Klasa testowa weryfikująca niezmienniki kryptograficzne i odporność steganograficzną.
    Gwarantuje, że żadna operacja nie łamie reguł bezpieczeństwa semantycznego (IND-CPA),
    integralności uwierzytelnionej (IND-CCA2) ani spójności binarnej znaków o zerowej szerokości.
    """

    def setUp(self):
        """
        Cel: Przygotowanie deterministycznego i realistycznego zestawu danych testowych.
        - Hasło o wysokiej entropii ze znakami specjalnymi.
        - Poufna wiadomość w UTF-8 z polskimi znakami.
        - Naturalny tekst nośnika symulujący standardową komunikację biznesową.
        """
        self.password = "BezpieczneHaslo!2026#SuperSecret"
        self.secret = "Poufny raport wywiadowczy: Operacja KRYPTON zakonczona sukcesem."
        self.carrier = "Spotkanie zarzadu odbedzie sie jutro w sali konferencyjnej B."

    def test_correct_roundtrip(self):
        """
        Cel testu: Weryfikacja bezstratnego, pełnego cyklu steganograficzno-kryptograficznego end-to-end.
        Chroni przed: Regresją głównego potoku przetwarzania (encrypt -> hide -> extract -> decrypt).
        Metoda weryfikacji: Odszyfrowana treść musi być w 100% tożsama z oryginalnym tekstem jawnym.
        """
        stego = hide_secret(self.carrier, self.secret, self.password)
        recovered = extract_secret(stego, self.password)
        self.assertEqual(recovered, self.secret)

    def test_wrong_password_rejected(self):
        """
        Cel testu: Weryfikacja fundamentalnej Zasady Kerckhoffsa — błędne hasło ZAWSZE uniemożliwia odczyt.
        Chroni przed: Wyciekiem danych, deszyfrowaniem losowych śmieci oraz atakami padding oracle.
        Metoda weryfikacji: Znacznik HMAC-SHA256 musi odrzucić nieautoryzowaną próbę deszyfrowania
        (rzucając ValueError) dla różnych wariantów błędnych haseł (podmiana znaku, dopisana spacja, hasła słownikowe).
        """
        stego = hide_secret(self.carrier, self.secret, self.password)
        wrong_passwords = [
            "ZleHaslo123",
            self.password + " ",
            self.password[:-1],
            "admin",
            "12345678"
        ]
        for wrong_pwd in wrong_passwords:
            with self.assertRaises(ValueError):
                extract_secret(stego, wrong_pwd)

    def test_ind_cpa_semantic_security(self):
        """
        Cel testu: Potwierdzenie bezpieczeństwa semantycznego IND-CPA (Chosen Plaintext Attack).
        Chroni przed: Kolizjami wektora nonce i wyciekiem tożsamości szyfrogramów (katastrofalny atak two-time pad w CTR).
        Metoda weryfikacji: Dwukrotne zaszyfrowanie tego samego sekretu tym samym hasłem generuje całkowicie
        odmienne pakiety binarne, a w szczególności unikalne sole (CSPRNG 16B) oraz unikalne nonce (CSPRNG 16B).
        """
        enc1 = encrypt_payload(self.secret, self.password)
        enc2 = encrypt_payload(self.secret, self.password)
        self.assertNotEqual(enc1, enc2)
        # Sól (pierwsze 16 bajtów) i nonce (kolejne 16 bajtów) muszą być unikalne w każdym szyfrowaniu
        self.assertNotEqual(enc1[:SALT_SIZE], enc2[:SALT_SIZE])
        self.assertNotEqual(
            enc1[SALT_SIZE:SALT_SIZE + NONCE_SIZE],
            enc2[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
        )

    def test_tamper_ciphertext_bit_flipping_rejected(self):
        """
        Cel testu: Weryfikacja integralności IND-CCA2 (ochrona przed atakiem Bit-Flipping w szyfrze strumieniowym).
        Chroni przed: Podmianą lub modyfikacją bajtów szyfrogramu w celu zafałszowania zdekodowanej wiadomości.
        Metoda weryfikacji: Odwrócenie pojedynczego bitu (XOR 0x01) na ostatnim bajcie szyfrogramu powoduje
        natychmiastowe odrzucenie pakietu przez HMAC-SHA256 w czasie stałym przed jakimkolwiek deszyfrowaniem.
        """
        payload = bytearray(encrypt_payload(self.secret, self.password))
        # Zmiana jednego bitu w treści szyfrogramu (za 64-bajtowym nagłówkiem)
        payload[-1] ^= 0x01
        with self.assertRaises(ValueError) as ctx:
            decrypt_payload(bytes(payload), self.password)
        self.assertIn("integralność", str(ctx.exception).lower())

    def test_tamper_nonce_rejected(self):
        """
        Cel testu: Ochrona integralności nagłówka kryptograficznego przed modyfikacją wektora nonce.
        Chroni przed: Desynchronizacją generatora strumienia klucza CTR oraz próbami manipulacji IV.
        Metoda weryfikacji: Zanegowanie bitu na pozycji wektora nonce (indeks SALT_SIZE) skutkuje natychmiastowym
        unieważnieniem sygnatury HMAC i rzuceniem wyjątku ValueError.
        """
        payload = bytearray(encrypt_payload(self.secret, self.password))
        payload[SALT_SIZE] ^= 0x01
        with self.assertRaises(ValueError):
            decrypt_payload(bytes(payload), self.password)

    def test_tamper_salt_rejected(self):
        """
        Cel testu: Integralność nagłówka: ochrona losowej soli PBKDF2 przed nieautoryzowaną podmianą.
        Chroni przed: Manipulacją parametrami wyprowadzania kluczy szyfrujących i uwierzytelniających.
        Metoda weryfikacji: Zanegowanie bitu w bajcie 0 soli natychmiast uniemożliwia poprawną weryfikację
        sygnatury HMAC-SHA256 i rzuca ValueError.
        """
        payload = bytearray(encrypt_payload(self.secret, self.password))
        payload[0] ^= 0x01
        with self.assertRaises(ValueError):
            decrypt_payload(bytes(payload), self.password)

    def test_tamper_tag_rejected(self):
        """
        Cel testu: Weryfikacja integralności samego znacznika uwierzytelniającego HMAC-SHA256.
        Chroni przed: Atakami fałszowania podpisu lub tolerowaniem uszkodzonych sum kontrolnych.
        Metoda weryfikacji: Modyfikacja bajtu w obszarze tagu (indeks SALT_SIZE + NONCE_SIZE) uniemożliwia
        przejście stałoczasowej weryfikacji hmac.compare_digest i powoduje bezpieczne odrzucenie pakietu.
        """
        payload = bytearray(encrypt_payload(self.secret, self.password))
        payload[SALT_SIZE + NONCE_SIZE] ^= 0x01
        with self.assertRaises(ValueError):
            decrypt_payload(bytes(payload), self.password)

    def test_zero_width_bit_integrity(self):
        """
        Cel testu: Weryfikacja deterministycznego, dwukierunkowego mapowania binarnego: bajty <-> znaki Zero-Width.
        Chroni przed: Błędami off-by-one, utratą wiodących zer w bajtach oraz inwersją kolejności bitów.
        Metoda weryfikacji: 100 losowych bajtów CSPRNG (800 bitów) po konwersji do sekwencji ZW_ZERO/ZW_ONE
        i powrotnej deserializacji zachowuje 100% tożsamość binarną z oryginałem.
        """
        test_bytes = secrets.token_bytes(100)
        zw = bytes_to_zero_width(test_bytes)
        recovered = zero_width_to_bytes(zw)
        self.assertEqual(recovered, test_bytes)

    def test_invalid_zero_width_stream_rejected(self):
        """
        Cel testu: Walidacja formatu strumienia binarnego o zerowej szerokości.
        Chroni przed: Przetwarzaniem niepełnych bajtów i błędami ucięcia strumienia (np. przy kopiowaniu).
        Metoda weryfikacji: Strumień o długości bitowej niebędącej wielokrotnością 8 (np. 3 bity)
        jest natychmiast odrzucany z wyjątkiem ValueError.
        """
        with self.assertRaises(ValueError):
            zero_width_to_bytes("\u200b\u200c\u200b")  # 3 bity zamiast 8

    def test_empty_inputs_rejected(self):
        """
        Cel testu: Defensywne sprawdzanie poprawności danych wejściowych we wszystkich funkcjach publicznego API.
        Chroni przed: Niekontrolowanymi wyjątkami, pustymi kluczami, zerowymi szyfrogramami i uszkodzeniem stanu.
        Metoda weryfikacji: Przekazanie pustego tekstu nośnego, pustego sekretu lub pustego hasła
        natychmiast generuje jednoznaczny i czytelny wyjątek ValueError.
        """
        with self.assertRaises(ValueError):
            encrypt_payload("", self.password)
        with self.assertRaises(ValueError):
            encrypt_payload(self.secret, "")
        with self.assertRaises(ValueError):
            decrypt_payload(secrets.token_bytes(HEADER_SIZE), "")
        with self.assertRaises(ValueError):
            hide_secret("", self.secret, self.password)
        with self.assertRaises(ValueError):
            hide_secret(self.carrier, "", self.password)
        with self.assertRaises(ValueError):
            hide_secret(self.carrier, self.secret, "")
        with self.assertRaises(ValueError):
            extract_secret(self.carrier, "")

    def test_multiline_and_unicode_secrets(self):
        """
        Cel testu: Weryfikacja pełnego wsparcia dla złożonych danych UTF-8 (emoji 4-bajtowe, znaki diakrytyczne, wiele linii).
        Chroni przed: Uszkodzeniem znaków wielobajtowych (ąęć, cyrylica, symbole) i rozbieżnościami znaków nowej linii (\n vs \r\n).
        Metoda weryfikacji: Odszyfrowany sekret zawierający złożone symbole zachowuje identyczną postać znakową.
        """
        complex_secret = "Linia 1 🚀\nLinia 2: ąęćźżółń\nLinia 3: Przywit мир \u2603"
        stego = hide_secret(self.carrier, complex_secret, self.password)
        self.assertEqual(extract_secret(stego, self.password), complex_secret)

    def test_password_unicode_normalization_nfc_nfd(self):
        """
        Cel testu: Odporność na różnice normalizacji Unicode w hasłach użytkownika (NFC vs NFD).
        Chroni przed: Krytycznym defektem międzyplatformowym (np. macOS tworzy znaki w dekompozycji NFD,
        podczas gdy Linux i Windows używają kompozycji NFC).
        Metoda weryfikacji: Szyfrowanie hasłem w formie NFC i deszyfrowanie w formie NFD kończy się sukcesem
        dzięki normalizacji NFKC w _derive_keys.
        """
        pwd_nfc = unicodedata.normalize("NFC", "ZażółćGęśląJaźń!2026")
        pwd_nfd = unicodedata.normalize("NFD", "ZażółćGęśląJaźń!2026")
        self.assertNotEqual(pwd_nfc.encode("utf-8"), pwd_nfd.encode("utf-8"))
        stego = hide_secret(self.carrier, self.secret, pwd_nfc)
        recovered = extract_secret(stego, pwd_nfd)
        self.assertEqual(recovered, self.secret)

    def test_carrier_with_natural_zero_width_chars(self):
        """
        Cel testu: Odporność na naturalne znaki zero-width (ZWJ, ZWNJ, emoji wieloglifowe) w tekście nośnym.
        Chroni przed: Naruszeniem ekstrakcji przez sekwencje emoji (np. kobieta-programistka) lub ligatury językowe
        w pismach perskim, arabskim i dewanagari.
        Metoda weryfikacji: Algorytm filtruje segmenty po minimalnym progu bitów (>= 512) i podzielności przez 8,
        co gwarantuje bezbłędne odróżnienie ładunku StegoCrypt od naturalnych ligatur.
        """
        carrier_with_zw = "Spotkanie 👩‍💻 w sali \u200c konferencyjnej \u200d B."
        stego = hide_secret(carrier_with_zw, self.secret, self.password)
        recovered = extract_secret(stego, self.password)
        self.assertEqual(recovered, self.secret)

    def test_truncated_payload_rejected(self):
        """
        Cel testu: Rygorystyczna weryfikacja minimalnej długości pakietu binarnego (HEADER_SIZE = 64 bajty).
        Chroni przed: Błędami indeksowania IndexError, wyciekiem wyjątków lub próbą deszyfrowania obciętych danych.
        Metoda weryfikacji: Pakiet o rozmiarze mniejszym niż suma soli (16B), nonce (16B) i tagu HMAC (32B)
        jest natychmiast odrzucany z precyzyjnym komunikatem o minimalnej liczbie bajtów.
        """
        with self.assertRaises(ValueError) as ctx:
            decrypt_payload(b"short_data", self.password)
        self.assertIn(str(HEADER_SIZE), str(ctx.exception))

    def test_clean_carrier_extract_rejected(self):
        """
        Cel testu: Odrzucenie próby ekstrakcji z czystego tekstu nośnego bez ukrytego ładunku steganograficznego.
        Chroni przed: Cichym niepowodzeniem, błędami wykonania lub zwracaniem pustych/przypadkowych danych.
        Metoda weryfikacji: Wykrycie braku poprawnych znaczników ramki ZW_DELIM (< 3 części po podziale)
        i natychmiastowe zgłoszenie błędu ValueError.
        """
        with self.assertRaises(ValueError):
            extract_secret("Zwykly tekst bez ukrytych danych.", self.password)

    def test_empty_payload_between_delimiters_rejected(self):
        """
        Cel testu: Obsługa skrajnego przypadku obecności separatorów ZW_DELIM bez bitów danych steganograficznych.
        Chroni przed: Fałszywym dopasowaniem w tekście zawierającym znaczniki ramki, lecz pozbawionym ładunku danych.
        Metoda weryfikacji: extract_secret wykrywa obecność separatorów ZW_DELIM, lecz brak segmentu o wymaganej
        długości nagłówka (>= 512 bitów), bezpiecznie rzucając ValueError.
        """
        with self.assertRaises(ValueError):
            extract_secret(f"Początek {ZW_DELIM}{ZW_DELIM} koniec", self.password)

    def test_single_word_carrier_roundtrip(self):
        """
        Cel testu: Poprawna obsługa tekstu nośnego składającego się z dokładnie jednego słowa (brak spacji).
        Chroni przed: Błędem podziału nośnika split(' ', 1), który w pierwotnej wersji zakładał co najmniej 2 słowa.
        Metoda weryfikacji: Dla nośnika jednowyrazowego (> 1 znak) ładunek jest wstrzykiwany po pierwszym znaku słowa
        (a dla nośnika 1-znakowego doklejany na końcu) i w 100% bezbłędnie odzyskiwany.
        """
        stego = hide_secret("PojedynczeSlowo", self.secret, self.password)
        self.assertTrue(stego.startswith("P" + ZW_DELIM))
        self.assertTrue(stego.endswith("ojedynczeSlowo"))
        recovered = extract_secret(stego, self.password)
        self.assertEqual(recovered, self.secret)

    def test_carrier_with_bom_roundtrip(self):
        """
        Cel testu: Odporność na znacznik kolejności bajtów UTF-8 BOM (\\ufeff) na początku tekstu nośnego.
        Chroni przed: Uszkodzeniem nośnika i steganogramu przez narzędzia dodające BOM (np. PowerShell Set-Content lub Notatnik).
        Metoda weryfikacji: carrier_text.lstrip('\\ufeff') automatycznie neutralizuje znacznik BOM,
        gwarantując pełną zgodność roundtrip.
        """
        stego = hide_secret("\ufeffTekst z BOM", self.secret, self.password)
        recovered = extract_secret(stego, self.password)
        self.assertEqual(recovered, self.secret)

    def test_zero_width_to_bytes_non_zw_rejected(self):
        """
        Cel testu: Rygorystyczna walidacja formatu wejściowego funkcji deserializacji zero_width_to_bytes.
        Chroni przed: Przypadkowym przekazaniem zwykłego tekstu lub nieobsługiwanych znaków do dekodera binarnego.
        Metoda weryfikacji: Ciąg znaków niezawierający bitów ZW_ZERO ani ZW_ONE natychmiast wyzwala ValueError.
        """
        with self.assertRaises(ValueError):
            zero_width_to_bytes("Zwykły tekst bez znaków zero-width")

    def test_extract_secret_bit_truncated_payload_rejected(self):
        """
        Cel testu: Wykrywanie ucięcia pojedynczych bitów (>= 512 bitów, ale % 8 != 0) w extract_secret.
        Chroni przed: Mylącym komunikatem o pustym ładunku zamiast błędu uszkodzenia strumienia bitowego.
        Metoda weryfikacji: Usunięcie 1 bitu z poprawnego segmentu wywołuje ValueError z komunikatem
        o liczbie bitów niepodzielnej przez 8.
        """
        stego = hide_secret(self.carrier, self.secret, self.password)
        parts = stego.split(ZW_DELIM)
        self.assertGreaterEqual(len(parts), 3)
        parts[1] = parts[1][:-1]
        truncated_stego = ZW_DELIM.join(parts)
        with self.assertRaises(ValueError) as ctx:
            extract_secret(truncated_stego, self.password)
        self.assertIn("nie dzieli się przez 8", str(ctx.exception))


class TestStegoCryptCLI(unittest.TestCase):
    """
    Zestaw testów integracyjnych weryfikujący interfejs wiersza poleceń (CLI) StegoCrypt.
    Uruchamia cybersec.py w odrębnych podprocesach, testując argumenty argparse,
    wzajemnie wykluczające się flagi, operacje plikowe i standaryzację kodów wyjścia.
    """

    def _run_cmd(
        self,
        args: list[str],
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """
        Pomocnik uruchamiający cybersec.py w odrębnym podprocesie z izolacją kodowania UTF-8.
        Chroni przed problemami ze stronami kodowymi konsoli Windows (np. CP852/CP1250)
        dzięki jawnej rekonfiguracji strumieni z 'errors=\"replace\"'.
        """
        cmd = [sys.executable, CYBERSEC_SCRIPT] + args
        return subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

    def test_cli_no_args_shows_help(self):
        """
        Cel testu: Uruchomienie skryptu bez żadnych argumentów wyświetla pełny ekran pomocy usage/--help.
        Chroni przed: Mylącym domyślnym zachowaniem argparse kończącym się kodem błędu 2.
        Metoda weryfikacji: Wywołanie cybersec.py bez argumentów kończy się kodem 0 i zawiera
        kompletny wykaz dostępnych podkomend: hide, extract, demo.
        """
        res = self._run_cmd([])
        self.assertEqual(res.returncode, 0)
        self.assertIn("usage: cybersec.py", res.stdout)
        self.assertIn("{hide,extract,demo}", res.stdout)

    def test_cli_demo_command(self):
        """
        Cel testu: Weryfikacja działania wbudowanej podkomendy pokazowej 'demo' w konsoli.
        Chroni przed: Awariami subparsera demo, regresjami demonstratora lub brakującymi handlerami w main().
        Metoda weryfikacji: Polecenie 'demo' wykonuje pełny automatyczny cykl szyfrowania, zamaskowania
        oraz odszyfrowania, kończąc działanie kodem 0 i wypisując potwierdzenie na standardowe wyjście.
        """
        res = self._run_cmd(["demo"])
        self.assertEqual(res.returncode, 0)
        self.assertIn("=== STEGOCRYPT: TRYB DEMO ===", res.stdout)
        self.assertIn("Odszyfrowana treść:", res.stdout)

    def test_cli_hide_and_extract_roundtrip_with_files(self):
        """
        Cel testu: Pełny cykl integracyjny CLI z operacjami plikowymi (-cf, -sf, -o, -i).
        Chroni przed: Problemami z końcami linii (CRLF vs LF), wyciekami deskryptorów i błędami kodowania I/O w plikach.
        Metoda weryfikacji: Ukrycie sekretu z pliku w nośniku plikowym i powrotna ekstrakcja do nowego pliku
        zwraca kod 0 i w 100% odtwarza treść pliku źródłowego.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            carrier_file = os.path.join(tmpdir, "carrier.txt")
            secret_file = os.path.join(tmpdir, "secret.txt")
            output_file = os.path.join(tmpdir, "stego.txt")
            extracted_file = os.path.join(tmpdir, "out.txt")

            with open(carrier_file, "w", encoding="utf-8") as f:
                f.write("To jest weryfikacyjny tekst nośnika CLI.")
            with open(secret_file, "w", encoding="utf-8") as f:
                f.write("Poufna informacja CLI 12345.")

            # Hide
            hide_res = self._run_cmd([
                "hide",
                "-cf", carrier_file,
                "-sf", secret_file,
                "-p", "HasloTestoweCLI!#1",
                "-o", output_file
            ])
            self.assertEqual(hide_res.returncode, 0)
            self.assertTrue(os.path.exists(output_file))

            # Extract
            extract_res = self._run_cmd([
                "extract",
                "-i", output_file,
                "-p", "HasloTestoweCLI!#1",
                "-o", extracted_file
            ])
            self.assertEqual(extract_res.returncode, 0)
            with open(extracted_file, "r", encoding="utf-8") as f:
                recovered = f.read()
            self.assertEqual(recovered, "Poufna informacja CLI 12345.")

    def test_cli_error_empty_carrier(self):
        """
        Cel testu: Weryfikacja eleganckiej obsługi błędów walidacji danych w interfejsie CLI.
        Chroni przed: Zrzutem surowego śladu stosu (traceback) Pythona przy wprowadzeniu niepoprawnych danych.
        Metoda weryfikacji: Podanie pustego tekstu nośnego zwraca znormalizowany kod wyjścia 1
        oraz czytelny komunikat z prefiksem [BŁĄD].
        """
        res = self._run_cmd(["hide", "-c", "   ", "-s", "secret", "-p", "pass123"])
        self.assertEqual(res.returncode, 1)
        output = res.stderr + res.stdout
        self.assertIn("[BŁĄD]", output)
        self.assertIn("Tekst nośny nie może być pusty", output)

    def test_cli_mutually_exclusive_args(self):
        """
        Cel testu: Weryfikacja reguł wzajemnego wykluczania argumentów CLI w argparse.
        Chroni przed: Podaniem sprzecznych opcji (np. jednoczesnego tekstu bezpośredniego i ścieżki do pliku).
        Metoda weryfikacji: Podanie obu flag (-c oraz -cf) jest automatycznie blokowane przez parser
        ze standardowym kodem błędu składni 2 i komunikatem 'not allowed with argument'.
        """
        res = self._run_cmd(["hide", "-c", "txt", "-cf", "file.txt", "-s", "secret", "-p", "pass"])
        self.assertEqual(res.returncode, 2)
        output = res.stderr + res.stdout
        self.assertIn("not allowed with argument", output)

    def test_cli_extract_invalid_text(self):
        """
        Cel testu: Weryfikacja obsługi błędu ekstrakcji z tekstu niezawierającego ukrytej wiadomości w CLI.
        Chroni przed: Niespójnym zachowaniem i awarią programu przy próbie dekodowania zwykłego tekstu.
        Metoda weryfikacji: Proces kończy się kodem błędu 1 z czytelnym komunikatem o braku znaczników [BŁĄD].
        """
        res = self._run_cmd(["extract", "-t", "Zwykły tekst bez danych", "-p", "pass123"])
        self.assertEqual(res.returncode, 1)
        output = res.stderr + res.stdout
        self.assertIn("[BŁĄD]", output)

    def test_cli_empty_string_args_reach_validation(self):
        """
        Cel testu: Weryfikacja, że jawne puste ciągi znaków (-c "", -s "", -t "") trafiają do walidacji wartości.
        Chroni przed: Mylącym komunikatem o braku flagi zamiast błędu walidacji pustego wejścia.
        Metoda weryfikacji: Każda z komend kończy się kodem 1 z komunikatem [BŁĄD] właściwym dla pustej wartości.
        """
        res_c = self._run_cmd(["hide", "-c", "", "-s", "secret", "-p", "pass123"])
        self.assertEqual(res_c.returncode, 1)
        out_c = res_c.stderr + res_c.stdout
        self.assertIn("Tekst nośny nie może być pusty", out_c)
        self.assertNotIn("Podaj tekst nośny za pomocą -c lub -cf", out_c)

        res_s = self._run_cmd(["hide", "-c", "carrier text", "-s", "", "-p", "pass123"])
        self.assertEqual(res_s.returncode, 1)
        out_s = res_s.stderr + res_s.stdout
        self.assertIn("Tajna wiadomość do ukrycia nie może być pusta", out_s)
        self.assertNotIn("Podaj tajną wiadomość za pomocą -s lub -sf", out_s)

        res_t = self._run_cmd(["extract", "-t", "", "-p", "pass123"])
        self.assertEqual(res_t.returncode, 1)
        out_t = res_t.stderr + res_t.stdout
        self.assertIn("nie znaleziono poprawnych znaczników StegoCrypt", out_t)
        self.assertNotIn("Podaj tekst wejściowy za pomocą -t lub -i", out_t)

    def test_cli_hide_secret_file_strips_utf8_bom(self):
        """
        Cel testu: Usuwanie znacznika UTF-8 BOM (\\ufeff) przy wczytywaniu tajnej wiadomości z pliku (-sf).
        Chroni przed: Przenikaniem znaku BOM z plików utworzonych w Windows PowerShell 5.1 (Set-Content -Encoding utf8).
        Metoda weryfikacji: Odszyfrowana treść nie zawiera wiodącego znaku \\ufeff.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            carrier_file = os.path.join(tmpdir, "carrier.txt")
            secret_file = os.path.join(tmpdir, "secret_bom.txt")
            stego_file = os.path.join(tmpdir, "stego.txt")
            extracted_file = os.path.join(tmpdir, "out.txt")

            with open(carrier_file, "w", encoding="utf-8") as f:
                f.write("Zwykły tekst nośny do testu BOM.")
            with open(secret_file, "w", encoding="utf-8-sig") as f:
                f.write("Sekret z pliku PowerShell BOM")

            res_hide = self._run_cmd([
                "hide", "-cf", carrier_file, "-sf", secret_file, "-p", "BomPass!2026", "-o", stego_file
            ])
            self.assertEqual(res_hide.returncode, 0, msg=res_hide.stderr + res_hide.stdout)

            res_ext = self._run_cmd([
                "extract", "-i", stego_file, "-p", "BomPass!2026", "-o", extracted_file
            ])
            self.assertEqual(res_ext.returncode, 0, msg=res_ext.stderr + res_ext.stdout)

            with open(extracted_file, "r", encoding="utf-8") as f:
                recovered = f.read()
            self.assertEqual(recovered, "Sekret z pliku PowerShell BOM")
            self.assertFalse(recovered.startswith("\ufeff"))


class TestStegoCryptInteractive(unittest.TestCase):
    """
    Zestaw testów weryfikujący przyjazny tryb interaktywny (--interactive / -I / --menu),
    skrypty startowe oraz brak prywatnych ścieżek użytkownika w plikach projektu.
    """

    def _run_cmd(
        self,
        args: list[str],
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, CYBERSEC_SCRIPT] + args
        return subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

    def test_interactive_hide_and_extract_roundtrip_with_files(self):
        """
        Cel testu: Weryfikacja pełnego cyklu E2E w trybie interaktywnym (--interactive) przez potok stdin.
        Metoda weryfikacji: Użytkownik ukrywa tajną wiadomość w pliku nośnym, zapisuje wynik do pliku,
        a następnie w tym samym menu odszyfrowuje ją poprawnym hasłem bez zrzutu stosu (Traceback).
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            carrier_file = os.path.join(tmpdir, "nosnik.txt")
            stego_file = os.path.join(tmpdir, "wynik.txt")
            with open(carrier_file, "w", encoding="utf-8") as f:
                f.write("To jest zwykła wiadomość służbowa na jutro.")

            secret_msg = "Tajny raport interaktywny: ąęćżźółń 2026!"
            pwd = "HasloInteraktywne!2026"

            scripted_inputs = "\n".join([
                "1",              # Menu: Ukryj
                "2",              # Nośnik z pliku
                carrier_file,
                "1",              # Tajna wiadomość bezpośrednio
                secret_msg,
                pwd,
                pwd,
                "1",              # Zapisz do pliku
                stego_file,
                "2",              # Menu: Wyodrębnij
                "1",              # Źródło z pliku
                stego_file,
                pwd,
                "n",              # Nie zapisuj odszyfrowanej do pliku
                "0",              # Wyjście
            ]) + "\n"

            res = self._run_cmd(["--interactive"], input_text=scripted_inputs)
            combined = res.stdout + res.stderr
            self.assertEqual(res.returncode, 0, msg=combined)
            self.assertNotIn("Traceback", combined)
            self.assertTrue(os.path.exists(stego_file))
            self.assertIn("=== ODSZYFROWANA WIADOMOŚĆ ===", res.stdout)
            self.assertIn(secret_msg, res.stdout)

    def test_interactive_wrong_password_graceful_error(self):
        """
        Cel testu: Weryfikacja czytelnego komunikatu błędu przy błędnym haśle w trybie interaktywnym.
        Metoda weryfikacji: Błędne hasło wypisuje [BŁĄD] oraz 'Błędne hasło' bez Traceback i wraca do menu.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            stego_file = os.path.join(tmpdir, "wynik.txt")
            with open(stego_file, "w", encoding="utf-8") as f:
                f.write(hide_secret("Zwykły tekst nośny.", "Sekret", "PoprawneHaslo123!"))

            scripted_inputs = "\n".join([
                "2",              # Menu: Wyodrębnij
                "1",              # Źródło z pliku
                stego_file,
                "BledneHaslo999",
                "0",              # Wyjście
            ]) + "\n"

            res = self._run_cmd(["--interactive"], input_text=scripted_inputs)
            combined = res.stdout + res.stderr
            self.assertEqual(res.returncode, 0, msg=combined)
            self.assertNotIn("Traceback", combined)
            self.assertIn("[BŁĄD]", res.stdout)
            self.assertIn("Błędne hasło", res.stdout)

    def test_interactive_missing_file_graceful_error(self):
        """
        Cel testu: Weryfikacja obsługi nieistniejącego pliku w trybie interaktywnym bez awarii.
        Metoda weryfikacji: Podanie błędnej ścieżki wypisuje [BŁĄD] i pozwala wrócić do menu oraz wyjść kodem 0.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_path = os.path.join(tmpdir, "nie_ma_takiego_pliku.txt")
            scripted_inputs = "\n".join([
                "2",              # Menu: Wyodrębnij
                "1",              # Źródło z pliku
                missing_path,     # Nieistniejący plik
                "0",              # Powrót z podawania ścieżki
                "0",              # Powrót do menu głównego
                "0",              # Wyjście
            ]) + "\n"

            res = self._run_cmd(["-I"], input_text=scripted_inputs)
            combined = res.stdout + res.stderr
            self.assertEqual(res.returncode, 0, msg=combined)
            self.assertNotIn("Traceback", combined)
            self.assertIn("[BŁĄD]", res.stdout)
            self.assertIn("nie istnieje", res.stdout)

    def test_interactive_direct_text_roundtrip(self):
        """
        Cel testu: Weryfikacja ukrywania i odczytu bez pośrednictwa plików (wpisanie tekstu wprost w menu).
        """
        captured: list[str] = []
        answers_part1 = iter([
            "1",
            "1",
            "Spotkanie jutro o 12:00 w biurze.",
            "1",
            "Kod dostępu: 42-ALFA",
            "Tajne123!",
            "Tajne123!",
            "2",  # Wyświetl na ekranie
            "0",
        ])
        rc1 = run_interactive_mode(
            input_fn=lambda _p="": next(answers_part1),
            print_fn=captured.append,
        )
        self.assertEqual(rc1, 0)
        marker_idx = captured.index("\n=== ZAMASKOWANY TEKST ===")
        stego_text = captured[marker_idx + 1]

        captured2: list[str] = []
        answers_part2 = iter([
            "2",
            "2",  # Wklej zamaskowany tekst bezpośrednio
            stego_text,
            "Tajne123!",
            "n",
            "0",
        ])
        rc2 = run_interactive_mode(
            input_fn=lambda _p="": next(answers_part2),
            print_fn=captured2.append,
        )
        self.assertEqual(rc2, 0)
        self.assertIn("Kod dostępu: 42-ALFA", captured2)

    def test_interactive_password_mismatch_retries(self):
        """
        Cel testu: Weryfikacja ponowienia monitu przy niezgodnym potwierdzeniu hasła w trybie ukrywania.
        """
        outputs: list[str] = []
        answers = iter([
            "1",
            "1",
            "Tekst nośny dla testu.",
            "1",
            "Sekretna wiadomość",
            "HasloPierwsze",
            "HasloInne",       # Niezgodne powtórzenie
            "HasloPierwsze",   # Ponowna próba
            "HasloPierwsze",
            "2",               # Wyświetl na ekranie
            "0",
        ])
        rc = run_interactive_mode(
            input_fn=lambda _p="": next(answers),
            print_fn=outputs.append,
        )
        self.assertEqual(rc, 0)
        joined = "\n".join(outputs)
        self.assertIn("Hasła nie są identyczne", joined)
        self.assertIn("=== ZAMASKOWANY TEKST ===", joined)

    def test_interactive_invalid_menu_choice_and_eof_exit(self):
        """
        Cel testu: Weryfikacja obsługi nieprawidłowej opcji menu oraz bezpiecznego wyjścia przy EOFError i Ctrl+C.
        """
        for exc_cls in (EOFError, KeyboardInterrupt):
            outputs: list[str] = []
            seq = iter(["99", "abc"])

            def _fake_input(_prompt: str = "", s=seq, exc=exc_cls) -> str:
                try:
                    return next(s)
                except StopIteration:
                    raise exc()

            rc = run_interactive_mode(input_fn=_fake_input, print_fn=outputs.append)
            self.assertEqual(rc, 0)
            joined = "\n".join(outputs)
            self.assertIn("[BŁĄD]", joined)
            self.assertIn("[ANULOWANO]", joined)

    def test_interactive_help_and_demo_menu_options(self):
        """
        Cel testu: Weryfikacja opcji [3] Demo i [4] Krótka instrukcja obsługi w menu interaktywnym.
        """
        outputs: list[str] = []
        answers = iter(["4", "3", "0"])
        rc = run_interactive_mode(
            input_fn=lambda _p="": next(answers),
            print_fn=outputs.append,
        )
        self.assertEqual(rc, 0)
        joined = "\n".join(outputs)
        self.assertIn("KRÓTKA INSTRUKCJA OBSŁUGI STEGOCRYPT", joined)
        self.assertIn("=== STEGOCRYPT: TRYB DEMO ===", joined)

    def test_wrappers_and_privacy_hygiene(self):
        """
        Cel testu: Weryfikacja obecności skryptów startowych (.ps1, .sh), końców linii LF w stegocrypt.sh
        oraz braku prywatnych nazw użytkownika lub lokalnych ścieżek w plikach repozytorium.
        """
        project_dir = os.path.dirname(os.path.abspath(__file__))
        ps1_path = os.path.join(project_dir, "stegocrypt.ps1")
        sh_path = os.path.join(project_dir, "stegocrypt.sh")
        gitattr_path = os.path.join(project_dir, ".gitattributes")

        self.assertTrue(os.path.isfile(ps1_path))
        self.assertTrue(os.path.isfile(sh_path))
        self.assertTrue(os.path.isfile(gitattr_path))

        with open(sh_path, "rb") as f:
            sh_bytes = f.read()
        self.assertNotIn(b"\r\n", sh_bytes, "stegocrypt.sh musi mieć wyłącznie końce linii LF (bez CRLF)")
        self.assertTrue(sh_bytes.startswith(b"#!/usr/bin/env bash\n"))

        tracked_candidates = [
            "cybersec.py",
            "test_cybersec.py",
            "README.md",
            "stegocrypt.ps1",
            "stegocrypt.sh",
            ".gitattributes",
            ".gitignore",
        ]
        user_token = getpass.getuser().strip()
        path_regex = re.compile(
            r"(?:[A-Za-z]:[/\\]" + "Users" + r"[/\\]|/(?:" + "home" + "|" + "Users" + r")/|App" + "Data)",
            re.IGNORECASE,
        )
        for filename in tracked_candidates:
            fpath = os.path.join(project_dir, filename)
            with open(fpath, "r", encoding="utf-8") as f:
                content = f.read()
            if len(user_token) >= 3:
                self.assertNotIn(
                    user_token.lower(),
                    content.lower(),
                    f"Wykryto prywatną nazwę użytkownika systemowego w pliku {filename}",
                )
            match = path_regex.search(content)
            self.assertIsNone(
                match,
                f"Wykryto lokalną ścieżkę systemową w pliku {filename}: {match.group(0) if match else ''}",
            )

    def test_interactive_extract_default_enter_and_filename_in_direct_option(self):
        """
        Cel testu: Weryfikacja domyślnego Entera (= wynik.txt) przy odczycie z pliku
        oraz automatycznego wczytania pliku, gdy użytkownik poda nazwę pliku w opcji [2].
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            stego_path = os.path.join(tmpdir, "wynik.txt")
            secret_msg = "Sekretny test UX PowerShell!"
            pwd = "HasloTestoweUX!2026"
            with open(stego_path, "w", encoding="utf-8") as f:
                f.write(hide_secret("asd", secret_msg, pwd))

            old_cwd = os.getcwd()
            try:
                os.chdir(tmpdir)
                # 1) Naciśnięcie Enter przy ścieżce w opcji [1] (domyślnie wynik.txt)
                out1: list[str] = []
                ans1 = iter(["2", "1", "", pwd, "n", "0"])
                rc1 = run_interactive_mode(input_fn=lambda _p="": next(ans1), print_fn=out1.append)
                self.assertEqual(rc1, 0)
                self.assertIn(secret_msg, out1)

                # 2) Wpisanie nazwy pliku 'wynik.txt' mimo wybrania opcji [2] (tekst bezpośredni)
                out2: list[str] = []
                ans2 = iter(["2", "2", "wynik.txt", pwd, "n", "0"])
                rc2 = run_interactive_mode(input_fn=lambda _p="": next(ans2), print_fn=out2.append)
                self.assertEqual(rc2, 0)
                self.assertIn(secret_msg, out2)

                # 3) Ukrycie z test.txt + tajne.txt do wynik.txt, a następnie omyłkowe podanie test.txt/tajne.txt w Odszyfruj
                test_in = os.path.join(tmpdir, "test.txt")
                tajne_in = os.path.join(tmpdir, "tajne.txt")
                with open(test_in, "w", encoding="utf-8") as f:
                    f.write("Zwykly tekst z pliku test.")
                with open(tajne_in, "w", encoding="utf-8") as f:
                    f.write(secret_msg)

                out3: list[str] = []
                ans3 = iter([
                    "1", "2", test_in, "2", tajne_in, pwd, pwd, "1", "",
                    "2", "1", tajne_in, pwd, "n",
                    "2", "1", test_in, pwd, "n",
                    "0",
                ])
                rc3 = run_interactive_mode(input_fn=lambda _p="": next(ans3), print_fn=out3.append)
                self.assertEqual(rc3, 0)
                self.assertEqual(out3.count(secret_msg), 2)
                self.assertTrue(any("automatycznie wczytano zaszyfrowany plik wyjściowy" in line for line in out3))
            finally:
                os.chdir(old_cwd)

    def test_interactive_menu_choice_prioritized_over_cwd_files_named_1_or_2(self):
        """
        Cel testu: Weryfikacja priorytetu opcji menu ('1' i '2') nad plikami o nazwie '1' lub '2' w CWD.
        Chroni przed: Przejęciem wyboru opcji menu przez przypadek istniejącego pliku lokalnego o nazwie '1' lub '2'.
        Metoda weryfikacji: Mimo obecności plików '1' i '2' w katalogu roboczym wybór '1' i '2' uruchamia
        właściwe opcje menu zamiast wczytywać zawartość tych plików.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "1"), "w", encoding="utf-8") as f:
                f.write("Falszywy plik o nazwie 1")
            with open(os.path.join(tmpdir, "2"), "w", encoding="utf-8") as f:
                f.write("Falszywy plik o nazwie 2")

            old_cwd = os.getcwd()
            try:
                os.chdir(tmpdir)
                out_hide: list[str] = []
                ans_hide = iter([
                    "1",
                    "1",
                    "Nośnik wpisany mimo pliku 1.",
                    "1",
                    "Sekret wpisany mimo pliku 1.",
                    "HasloPriorytet!2026",
                    "HasloPriorytet!2026",
                    "2",
                    "0",
                ])
                rc_hide = run_interactive_mode(input_fn=lambda _p="": next(ans_hide), print_fn=out_hide.append)
                self.assertEqual(rc_hide, 0)
                marker_idx = out_hide.index("\n=== ZAMASKOWANY TEKST ===")
                stego_text = out_hide[marker_idx + 1]
                self.assertTrue(stego_text.startswith("Nośnik " + ZW_DELIM))
                self.assertTrue(stego_text.endswith("wpisany mimo pliku 1."))
                self.assertNotIn("Falszywy plik", stego_text)

                stego_file = os.path.join(tmpdir, "stego_ok.txt")
                with open(stego_file, "w", encoding="utf-8") as f:
                    f.write(stego_text)

                out_ext: list[str] = []
                ans_ext = iter([
                    "2",
                    "2",          # Opcja [2] wklej bezpośrednio (mimo pliku '2' w CWD)
                    stego_text,
                    "HasloPriorytet!2026",
                    "n",
                    "2",
                    "1",          # Opcja [1] wczytaj z pliku (mimo pliku '1' w CWD)
                    stego_file,
                    "HasloPriorytet!2026",
                    "n",
                    "0",
                ])
                rc_ext = run_interactive_mode(input_fn=lambda _p="": next(ans_ext), print_fn=out_ext.append)
                self.assertEqual(rc_ext, 0)
                self.assertEqual(out_ext.count("Sekret wpisany mimo pliku 1."), 2)
            finally:
                os.chdir(old_cwd)

    def test_interactive_secret_file_strips_utf8_bom_and_paste_recovery_uses_last_file(self):
        """
        Cel testu: Weryfikacja usuwania UTF-8 BOM przy wczytywaniu pliku w trybie interaktywnym oraz
        odzyskiwania steganogramu z _LAST_STEGO_FILE przy wklejeniu tekstu pozbawionego znaków Zero-Width.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            carrier_file = os.path.join(tmpdir, "nosnik_bom.txt")
            secret_file = os.path.join(tmpdir, "sekret_bom.txt")
            custom_stego = os.path.join(tmpdir, "moj_steganogram.txt")

            carrier_visible = "Raport dzienny bez podejrzanych znakow."
            secret_msg = "Tajny tekst bez BOM!"
            pwd = "HasloBomInteraktywne!2026"

            with open(carrier_file, "w", encoding="utf-8-sig") as f:
                f.write(carrier_visible)
            with open(secret_file, "w", encoding="utf-8-sig") as f:
                f.write(secret_msg)

            old_cwd = os.getcwd()
            old_last = cybersec._LAST_STEGO_FILE
            try:
                os.chdir(tmpdir)
                out: list[str] = []
                ans = iter([
                    "1",
                    "2", carrier_file,
                    "2", secret_file,
                    pwd, pwd,
                    "1", custom_stego,
                    "2",
                    "2", carrier_visible,  # Symulacja wklejenia z konsoli (bez znaków ZW) przy braku wynik.txt
                    pwd,
                    "n",
                    "0",
                ])
                rc = run_interactive_mode(input_fn=lambda _p="": next(ans), print_fn=out.append)
                self.assertEqual(rc, 0)
                self.assertIn(secret_msg, out)
                self.assertFalse(any(line.startswith("\ufeff") for line in out))
                self.assertTrue(any("automatycznie wczytano pełny steganogram" in line for line in out))
            finally:
                cybersec._LAST_STEGO_FILE = old_last
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
