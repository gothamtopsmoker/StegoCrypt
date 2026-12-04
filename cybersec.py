"""
Moduł steganograficzno-kryptograficzny (StegoCrypt).
Ukrywa zaszyfrowane dane (szyfr strumieniowy PBKDF2 + HMAC-CTR + Encrypt-then-MAC)
wewnątrz zwykłego tekstu przy użyciu niewidzialnych znaków Unicode o zerowej szerokości.

GWARANCJE BEZPIECZEŃSTWA (Zasada Kerckhoffsa):
System jest w pełni bezpieczny nawet przy otwartym kodzie źródłowym.
Bez znajomości hasła żaden atakujący nie jest w stanie:
1. Odszyfrować treści (bezpieczeństwo semantyczne IND-CPA - losowa sól i losowy nonce).
2. Zmodyfikować ani sfabrykować zaszyfrowanej treści (bezpieczeństwo integralności IND-CCA2 - HMAC-SHA256 w stałym czasie).
3. Przeprowadzić ataku słownikowego bez ogromnego kosztu obliczeniowego (OWASP standard: PBKDF2 600 000 iteracji).

STRUKTURA PAKIETU BINARNEGO (stały 64-bajtowy nagłówek + szyfrogram):
+-----------------+------------------+-------------------+--------------------+
| Sól PBKDF2      | Nonce CTR        | HMAC-SHA256 Tag   | Szyfrogram (CTR)   |
| (16 bajtów)     | (16 bajtów)      | (32 bajty)        | (zmienna długość)  |
+-----------------+------------------+-------------------+--------------------+

KODOWANIE STEGANOGRAFICZNE (Zero-Width Characters):
- Bit 0 -> \u200b (Zero-Width Space)
- Bit 1 -> \u200c (Zero-Width Non-Joiner)
- Delimiter -> \u200d (Zero-Width Joiner) - znacznik ramki steganogramu
"""

import argparse
import getpass
import hashlib
import hmac
import os
import secrets
import sys
import unicodedata

# [TROUBLESHOOTING / WINDOWS CONSOLE UTF-8]
# Domyślne strony kodowe konsoli Windows (np. CP1250, CP852, CP866) nie potrafią
# zakodować 3-bajtowych znaków Zero-Width Unicode, rzucając wyjątek UnicodeEncodeError.
# Wymuszenie kodowania UTF-8 z 'errors="replace"' zapobiega awarii programu podczas
# wypisywania tekstu nośnego zawierającego ukryte znaki na terminalu Windows.
if sys.platform == "win32":
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Stałe reprezentujące binarne znaki o zerowej szerokości:
ZW_ZERO = "\u200b"   # Zero-width space -> reprezentacja bitu 0
ZW_ONE = "\u200c"    # Zero-width non-joiner -> reprezentacja bitu 1
ZW_DELIM = "\u200d"  # Zero-width joiner -> znacznik początku i końca ukrytego ładunku

# Parametry kryptograficzne zgodne ze standardami OWASP i NIST:
# 600 000 iteracji PBKDF2-HMAC-SHA256: rekomendacja OWASP Password Storage (2023/2024),
# drastycznie zwiększa koszt obliczeniowy ataków brute-force na procesorach graficznych (GPU).
PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16   # 128 bitów losowej soli (NIST SP 800-132) - uniemożliwia ataki tęczowe (rainbow tables)
NONCE_SIZE = 16  # 128 bitów losowego wektora nonce dla trybu licznika CTR - gwarantuje unikalność strumienia
TAG_SIZE = 32    # 256 bitów sygnatury HMAC-SHA256 - gwarancja integralności kryptograficznej
HEADER_SIZE = SALT_SIZE + NONCE_SIZE + TAG_SIZE  # Stały nagłówek = 64 bajty (512 bitów w znakach ZW)

_LAST_STEGO_FILE: str | None = None


def _derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """
    Wyprowadza dwa kryptograficznie niezależne 256-bitowe klucze (szyfrujący i uwierzytelniający)
    z hasła i soli, stosując funkcję PBKDF2 z 600 000 iteracji SHA-256 (standard OWASP).
    Stosuje normalizację Unicode NFKC, aby zapobiec rozbieżnościom kodowania (np. NFC vs NFD).
    """
    if not isinstance(password, str) or not password:
        raise ValueError("Hasło nie może być puste.")

    # [TROUBLESHOOTING / UNICODE NORMALIZATION]:
    # Systemy operacyjne różnią się reprezentacją znaków diakrytycznych (np. macOS używa
    # dekompozycji NFD, a Windows/Linux kompozycji NFC). Bez normalizacji to samo hasło
    # 'Zażółć' generowałoby różne ciągi bajtów UTF-8, uniemożliwiając deszyfrowanie między
    # różnymi platformami. Zastosowanie formy NFKC ujednolica znaki do kanonicznej postaci.
    norm_password = unicodedata.normalize("NFKC", password)

    # [SEPARACJA KLUCZY / KEY SEPARATION]:
    # Zgodnie z zasadami inżynierii kryptograficznej (NIST SP 800-108), ten sam klucz nie może
    # być używany jednocześnie do szyfrowania i uwierzytelniania.
    # PBKDF2 generuje 64 bajty (dklen=64), które dzielimy na:
    # - pierwsze 32 bajty -> klucz szyfrowania (enc_key) dla HMAC-CTR
    # - kolejne 32 bajty -> klucz uwierzytelniania (mac_key) dla HMAC-SHA256
    derived = hashlib.pbkdf2_hmac(
        "sha256", norm_password.encode("utf-8"), salt, iterations=PBKDF2_ITERATIONS, dklen=64
    )
    return derived[:32], derived[32:]  # enc_key (32B), mac_key (32B)


def _xor_cipher(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Kryptograficznie bezpieczny szyfr strumieniowy PRF w trybie licznika (CTR).
    Wykorzystuje HMAC-SHA256 jako funkcję pseudolosową (PRF) z unikalnym wektorem nonce
    i 64-bitowym licznikiem bloków, co jest odporne na ataki length-extension.

    DLACZEGO HMAC-CTR:
    Standardowa biblioteka Pythona nie posiada wbudowanego sprzętowego AES bez zewnętrznych
    bibliotek C (np. cryptography). HMAC-SHA256 jako funkcja pseudolosowa (PRF) w trybie CTR
    zapewnia wysokie bezpieczeństwo kryptograficzne, jest w 100% przenośna i odporna na ataki
    rozszerzenia długości (length-extension attacks).
    Brak dopełnienia (padding) całkowicie eliminuje podatności typu Padding Oracle.
    """
    keystream = bytearray()
    counter = 0
    # Generowanie bloków strumienia klucza: HMAC(key, nonce || 64-bit_counter)
    # Zapewnia unikalny strumień dla każdego bloku bez możliwości powtórzenia keystreamu.
    while len(keystream) < len(data):
        block = hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        keystream.extend(block)
        counter += 1
    # Operacja XOR jest symetryczna: ta sama funkcja służy do szyfrowania i deszyfrowania (C = P ^ K, P = C ^ K)
    return bytes(b ^ k for b, k in zip(data, keystream[:len(data)]))


def encrypt_payload(secret: str, password: str) -> bytes:
    """
    Szyfruje tajną treść w standardzie Encrypt-then-MAC:
    1. Generuje unikalną sól (16B) oraz wektor nonce (16B) z kryptograficznego generatora systemu OS (CSPRNG).
    2. Szyfruje tekst jawny szyfrem strumieniowym HMAC-CTR.
    3. Tworzy znacznik autentyczności HMAC-SHA256 na nagłówku (sól + nonce) i szyfrogramie.
    Pakiet: [SALT(16B)] + [NONCE(16B)] + [HMAC_TAG(32B)] + [CIPHERTEXT]
    """
    if not secret:
        raise ValueError("Tajna wiadomość do ukrycia nie może być pusta.")
    if not password:
        raise ValueError("Hasło szyfrujące nie może być puste.")

    # Generowanie kryptograficznie bezpiecznych losowych wartości (CSPRNG systemu operacyjnego):
    # Gwarantuje bezpieczeństwo semantyczne IND-CPA - zaszyfrowanie tej samej wiadomości
    # tym samym hasłem daje za każdym razem całkowicie odmienny szyfrogram.
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    enc_key, mac_key = _derive_keys(password, salt)
    ciphertext = _xor_cipher(secret.encode("utf-8"), enc_key, nonce)

    # [ENCRYPT-THEN-MAC]:
    # Sygnatura HMAC obejmuje sól, nonce ORAZ szyfrogram.
    # Podpisanie soli i wektora nonce uniemożliwia atakującemu ich modyfikację (tampering)
    # lub podmianę wektora IV bez natychmiastowego wykrycia przez odbiorcę.
    mac = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
    return salt + nonce + mac + ciphertext


def decrypt_payload(raw_bytes: bytes, password: str) -> str:
    """
    Weryfikuje integralność danych i odszyfrowuje pakiet:
    1. Sprawdza minimalną długość nagłówka (64 bajty).
    2. Weryfikuje znacznik HMAC w czasie stałym (constant-time compare) przed jakimkolwiek odszyfrowaniem.
    3. Odrzuca próbę w razie błędnego hasła lub jakiejkolwiek modyfikacji bitów.
    """
    if not password:
        raise ValueError("Hasło deszyfrujące nie może być puste.")

    # Walidacja minimalnej długości pakietu binarnego (ochrona przed IndexError przy wycinaniu nagłówka)
    if len(raw_bytes) < HEADER_SIZE:
        raise ValueError(f"Pakiet danych jest zbyt krótki (wymagane min. {HEADER_SIZE} bajtów).")

    # Bezpieczne rozpakowanie stałego 64-bajtowego nagłówka
    salt = raw_bytes[:SALT_SIZE]
    nonce = raw_bytes[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    tag = raw_bytes[SALT_SIZE + NONCE_SIZE:HEADER_SIZE]
    ciphertext = raw_bytes[HEADER_SIZE:]

    enc_key, mac_key = _derive_keys(password, salt)
    expected_mac = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()

    # [BEZPIECZEŃSTWO PRZED ATAKAMI CZASOWYMI / TIMING ATTACKS]:
    # Użycie hmac.compare_digest gwarantuje porównanie w stałym czasie (constant-time).
    # Zwykłe porównanie '==' przerywa działanie na pierwszym niezgodnym bajcie,
    # co pozwalałoby na odtworzenie poprawnego tagu poprzez pomiar czasu odpowiedzi.
    if not hmac.compare_digest(tag, expected_mac):
        # Jednolity komunikat błędu nie ujawnia, czy niepoprawne było hasło, czy zmodyfikowano dane
        raise ValueError("Błędne hasło lub integralność danych naruszona.")

    # [ZASADA ENCRYPT-THEN-MAC]:
    # Deszyfrowanie następuje WYŁĄCZNIE po pomyślnej weryfikacji sygnatury kryptograficznej.
    # W razie naruszenia danych szyfrogram nigdy nie jest przetwarzany (ochrona IND-CCA2).
    decrypted_bytes = _xor_cipher(ciphertext, enc_key, nonce)
    try:
        return decrypted_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Błąd dekodowania tekstu UTF-8 po odszyfrowaniu.")


def bytes_to_zero_width(data: bytes) -> str:
    """
    Konwertuje surowe bajty na sekwencję niewidzialnych znaków Unicode:
    Każdy bajt to 8 bitów: '0' -> ZW_ZERO, '1' -> ZW_ONE.
    """
    # Każdy bajt konwertowany jest na 8 bitów ze stałym dopełnieniem zerami (08b)
    bits = "".join(f"{byte:08b}" for byte in data)
    return "".join(ZW_ONE if bit == "1" else ZW_ZERO for bit in bits)


def zero_width_to_bytes(zw_str: str) -> bytes:
    """
    Odczytuje niewidzialne znaki ze strumienia i rekonstruuje oryginalne bajty.
    Rygorystycznie waliduje wielokrotność 8 bitów i obecność danych.
    """
    # Filtrowanie: ignoruje wszelkie znaki inne niż bity zero-width (ZW_ZERO i ZW_ONE)
    bits = ["1" if ch == ZW_ONE else "0" for ch in zw_str if ch in (ZW_ZERO, ZW_ONE)]
    if not bits:
        raise ValueError("Nie znaleziono żadnych bitów ukrytego ładunku.")
    # [WALIDACJA SPÓJNOŚCI STRUMIENIA]:
    # Liczba bitów musi być wielokrotnością 8; w przeciwnym razie dane zostały uszkodzone lub ucięte
    if len(bits) % 8 != 0:
        raise ValueError(f"Uszkodzony ładunek steganograficzny: liczba bitów ({len(bits)}) nie dzieli się przez 8.")

    bit_string = "".join(bits)
    return bytes(int(bit_string[i:i+8], 2) for i in range(0, len(bit_string), 8))


def hide_secret(carrier_text: str, secret: str, password: str) -> str:
    """
    Ukrywa zaszyfrowaną wiadomość wewnątrz tekstu nośnego:
    1. Oczyszcza tekst nośny z BOM i weryfikuje zawartość.
    2. Szyfruje sekret i konwertuje na niewidzialne znaki.
    3. Wstrzykuje znaki pomiędzy pierwsze słowa, otaczając je separatorem ZW_DELIM.
    """
    # [TROUBLESHOOTING / POWERSHELL & WINDOWS UTF-8 BOM]:
    # Narzędzia konsoli Windows (np. Set-Content -Encoding utf8) dodają znacznik BOM (\ufeff).
    # Usunięcie wiodącego BOM zapobiega błędom w podziale tekstu i walidacji nośnika.
    carrier_text = carrier_text.lstrip("\ufeff")
    if not carrier_text.strip():
        raise ValueError("Tekst nośny nie może być pusty.")

    encrypted = encrypt_payload(secret, password)
    invisible_stream = bytes_to_zero_width(encrypted)

    # [LOKALIZACJA INIEKCJI STEGANOGRAFICZNEJ]:
    # Umieszczenie ładunku po pierwszym słowie tekstu nośnego zabezpiecza go przed
    # przypadkowym usunięciem przez edytory tekstu usuwające spacje początkowe/końcowe (trimming).
    words = carrier_text.split(" ", 1)
    if len(words) > 1:
        return f"{words[0]} {ZW_DELIM}{invisible_stream}{ZW_DELIM}{words[1]}"
    # [EDGE CASE / NOŚNIK JEDNOWYRAZOWY]:
    # Obsługa nośnika bez spacji (wstrzyknięcie wewnątrz słowa chroni przy zaznaczaniu tekstu)
    if len(carrier_text) > 1:
        return f"{carrier_text[0]}{ZW_DELIM}{invisible_stream}{ZW_DELIM}{carrier_text[1:]}"
    return f"{carrier_text}{ZW_DELIM}{invisible_stream}{ZW_DELIM}"


def extract_secret(stego_text: str, password: str) -> str:
    """
    Wydobywa ukryte bity z tekstu nośnego za pomocą bezpiecznego dopasowania separatorów ZW_DELIM.
    Odporne na obecność naturalnych ligatur językowych (ZWJ/ZWNJ) oraz sekwencji emoji.
    """
    # Podział na segmenty oddzielone znacznikiem ramki ZW_DELIM (\u200d)
    parts = stego_text.split(ZW_DELIM)
    if len(parts) < 3:
        raise ValueError("W podanym tekście nie znaleziono poprawnych znaczników StegoCrypt.")

    # [TROUBLESHOOTING / ODPORNOŚĆ NA EMOJI ZWJ I LIGATURY JĘZYKOWE]:
    # Znak U+200D (ZWJ) występuje naturalnie w ligaturach (arabski, perski, devanagari)
    # oraz w nowoczesnych sekwencjach emoji (np. kobieta-programista 👩‍💻 to U+1F469 + ZWJ + U+1F4BB).
    # Zwykłe pobranie parts[1] zawodziło, gdy nośnik zawierał emoji przed steganogramem!
    # Rozwiązanie: przeszukanie segmentów i dopasowanie tylko tego, który zawiera:
    # 1. Co najmniej 512 bitów (minimalny rozmiar nagłówka: 64B * 8)
    # 2. Całkowitą podzielność liczby bitów przez 8 (wyrównanie bajtowe)
    payload_part = None
    corrupted_part = None
    for part in parts[1:]:
        bits = [ch for ch in part if ch in (ZW_ZERO, ZW_ONE)]
        if len(bits) >= HEADER_SIZE * 8:
            if len(bits) % 8 == 0:
                payload_part = part
                break
            if corrupted_part is None:
                corrupted_part = part

    if not payload_part:
        if corrupted_part is not None:
            zero_width_to_bytes(corrupted_part)
        raise ValueError("Znaleziono znaczniki StegoCrypt, ale ładunek danych jest pusty.")

    raw_bytes = zero_width_to_bytes(payload_part)
    return decrypt_payload(raw_bytes, password)


def _get_password(args_password: str | None, prompt: str = "Wprowadź hasło: ") -> str:
    """
    Bezpieczne pobieranie hasła z obsługą błędów terminala i usuwaniem znaków końca linii (\\r, \\n).
    Gwarantuje, że hasło nie jest puste.
    """
    # [SANITYZACJA WEJŚCIA CLI]:
    # Usunięcie znaków \r i \n zapobiega usterkom powstałym przy przekazywaniu hasła
    # potokiem (pipe) lub ze schowka Windows.
    if args_password is not None:
        pwd = args_password.strip("\r\n")
        if not pwd:
            sys.exit("Błąd: Hasło nie może być puste.")
        return pwd

    # Bezpieczne wprowadzanie interaktywne (znaki nie pojawiają się w terminalu)
    try:
        pwd = getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        # Płynne wyjście w razie wciśnięcia Ctrl+C lub zamknięcia strumienia wejścia
        sys.exit("\n[ANULOWANO] Przerwano wprowadzanie hasła.")
    pwd = pwd.strip("\r\n")
    if not pwd:
        sys.exit("Błąd: Hasło nie może być puste.")
    return pwd


def _run_demo(print_fn=print) -> None:
    """Wspólna procedura demonstracyjna używana przez CLI 'demo' oraz tryb interaktywny."""
    print_fn("=== STEGOCRYPT: TRYB DEMO ===")
    demo_carrier = "Spotkanie projektowe odbędzie się jutro o godzinie 10:00."
    demo_secret = "Tajny token dostępowy do serwera C2: 9f8a-c142-b09e"
    demo_pass = "MojeHaslo2026!"

    print_fn(f"Oryginalny tekst nośny: {demo_carrier}")
    stego = hide_secret(demo_carrier, demo_secret, demo_pass)
    print_fn(f"Zamaskowany tekst (wizualnie identyczny): {stego}")
    decrypted = extract_secret(stego, demo_pass)
    print_fn(f"Odszyfrowana treść: {decrypted}")
    print_fn("\nAby zobaczyć listę poleceń CLI, uruchom: python cybersec.py --help")


def _normalize_user_path(raw_path: str) -> str:
    """Usuwa BOM, białe znaki oraz opcjonalne cudzysłowy z podanej przez użytkownika ścieżki."""
    cleaned = raw_path.lstrip("\ufeff").strip()
    if len(cleaned) >= 2 and (
        (cleaned[0] == '"' and cleaned[-1] == '"')
        or (cleaned[0] == "'" and cleaned[-1] == "'")
    ):
        cleaned = cleaned[1:-1].strip()
    return cleaned


def _read_text_file_safe(raw_path: str) -> str:
    """Bezpiecznie odczytuje plik tekstowy UTF-8, zgłaszając czytelny błąd ValueError."""
    path = _normalize_user_path(raw_path)
    if not path:
        raise ValueError("Ścieżka do pliku nie może być pusta.")
    if not os.path.exists(path):
        raise ValueError(f"Plik '{path}' nie istnieje.")
    if os.path.isdir(path):
        raise ValueError(f"Podana ścieżka '{path}' jest folderem, a nie plikiem.")
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().lstrip("\ufeff")
    except (OSError, UnicodeDecodeError) as e:
        raise ValueError(f"Nie można odczytać pliku '{path}': {e}")


def _write_text_file_safe(raw_path: str, content: str) -> str:
    """Bezpiecznie zapisuje treść UTF-8 do pliku, zwracając znormalizowaną ścieżkę."""
    path = _normalize_user_path(raw_path)
    if not path:
        raise ValueError("Nazwa pliku wyjściowego nie może być pusta.")
    if os.path.isdir(path):
        raise ValueError(f"Podana ścieżka '{path}' jest folderem, a nie plikiem.")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
    except (OSError, UnicodeEncodeError) as e:
        raise ValueError(f"Nie można zapisać pliku '{path}': {e}")
    return path


def _read_interactive_password(
    prompt: str,
    input_fn=input,
    getpass_fn=getpass.getpass,
    is_tty: bool | None = None,
) -> str:
    """
    Pobiera hasło w trybie interaktywnym:
    - na prawdziwym terminalu (TTY) maskuje znaki przez getpass,
    - przy potoku (pipe) lub w testach z własnym input_fn używa bezpiecznego odczytu linii.
    """
    if is_tty is None:
        is_tty = (input_fn is input) and sys.stdin.isatty()
    raw = getpass_fn(prompt) if is_tty else input_fn(prompt)
    pwd = raw.lstrip("\ufeff").strip("\r\n")
    if not pwd:
        raise ValueError("Hasło nie może być puste.")
    return pwd


def _prompt_interactive_password_pair(
    input_fn=input,
    print_fn=print,
    getpass_fn=getpass.getpass,
) -> str | None:
    """Pobiera hasło wraz z potwierdzeniem w trybie ukrywania (z możliwością ponowienia lub powrotu)."""
    while True:
        try:
            pwd = _read_interactive_password(
                "Podaj hasło szyfrujące (lub wpisz '0' aby wrócić): ",
                input_fn=input_fn,
                getpass_fn=getpass_fn,
            )
        except ValueError as e:
            print_fn(f"[BŁĄD] {e} Spróbuj ponownie.")
            continue

        if pwd == "0":
            return None

        try:
            confirm = _read_interactive_password(
                "Powtórz hasło: ",
                input_fn=input_fn,
                getpass_fn=getpass_fn,
            )
        except ValueError as e:
            print_fn(f"[BŁĄD] {e} Spróbuj ponownie.")
            continue

        if pwd != confirm:
            print_fn("[BŁĄD] Hasła nie są identyczne. Spróbuj ponownie.")
            continue
        return pwd


def _resolve_extract_file_fallback(
    raw_path: str, content: str, file_hint: str, prefer_file: bool, print_fn
) -> str:
    """Gdy w trybie odczytu wskazano zwykły plik wejściowy bez szyfrogramu, próbuje wczytać plik wynikowy."""
    if not prefer_file or ZW_DELIM in content:
        return content
    candidates: list[str] = []
    for cand in (_LAST_STEGO_FILE, file_hint):
        if cand and cand not in candidates and os.path.isfile(cand):
            candidates.append(cand)
    for cand in candidates:
        try:
            cand_content = _read_text_file_safe(cand)
        except ValueError:
            continue
        if ZW_DELIM in cand_content:
            print_fn(
                f"[INFO] Plik '{raw_path}' to oryginalny plik wejściowy bez szyfrogramu — automatycznie wczytano zaszyfrowany plik wyjściowy '{cand}'."
            )
            return cand_content
    return content


def _prompt_interactive_source(
    label: str,
    file_hint: str,
    allow_blank_warning: str,
    input_fn=input,
    print_fn=print,
    prefer_file: bool = False,
) -> str | None:
    """
    Prowadzi użytkownika przez wybór źródła tekstu: wpisanie ręczne albo wczytanie z pliku.
    Zwraca treść lub None, jeśli użytkownik wybierze powrót do menu [0].
    """
    while True:
        print_fn(f"\n--- {label} ---")
        if prefer_file:
            print_fn(f"[1] Wczytaj z pliku (.txt) (zalecane, np. {file_hint})")
            print_fn("[2] Wpisz lub wklej tekst bezpośrednio")
        else:
            print_fn("[1] Wpisz tekst bezpośrednio")
            print_fn(f"[2] Wczytaj z pliku (.txt) (np. {file_hint})")
        print_fn("[0] Powrót do menu głównego")

        choice = input_fn("Twój wybór: ").lstrip("\ufeff").strip()
        if choice == "0":
            return None

        direct_choice = "2" if prefer_file else "1"
        file_choice = "1" if prefer_file else "2"

        if choice not in (direct_choice, file_choice):
            norm_choice_path = _normalize_user_path(choice)
            if norm_choice_path and os.path.isfile(norm_choice_path):
                try:
                    content = _read_text_file_safe(norm_choice_path)
                    if not content.strip():
                        print_fn(f"[BŁĄD] {allow_blank_warning}")
                        continue
                    return _resolve_extract_file_fallback(norm_choice_path, content, file_hint, prefer_file, print_fn)
                except ValueError as e:
                    print_fn(f"[BŁĄD] {e}")
                    continue

        if choice == direct_choice:
            while True:
                text = input_fn(f"Wpisz treść ({label.lower()}) lub '0' aby wrócić: ")
                if text.strip() == "0":
                    break
                if not text.strip():
                    print_fn(f"[BŁĄD] {allow_blank_warning}")
                    continue
                if ZW_DELIM not in text:
                    norm_text_path = _normalize_user_path(text)
                    if norm_text_path and os.path.isfile(norm_text_path):
                        try:
                            content = _read_text_file_safe(norm_text_path)
                        except ValueError as e:
                            print_fn(f"[BŁĄD] {e}")
                            continue
                        if not content.strip():
                            print_fn(f"[BŁĄD] {allow_blank_warning}")
                            continue
                        return _resolve_extract_file_fallback(norm_text_path, content, file_hint, prefer_file, print_fn)
                    if prefer_file:
                        candidates: list[str] = []
                        for cand in (_LAST_STEGO_FILE, file_hint):
                            if cand and cand not in candidates and os.path.isfile(cand):
                                candidates.append(cand)
                        for cand in candidates:
                            try:
                                hint_content = _read_text_file_safe(cand)
                            except ValueError:
                                continue
                            if ZW_DELIM in hint_content:
                                visible = (
                                    hint_content.replace(ZW_ZERO, "")
                                    .replace(ZW_ONE, "")
                                    .replace(ZW_DELIM, "")
                                    .lstrip("\ufeff")
                                    .strip()
                                )
                                if visible == text.lstrip("\ufeff").strip():
                                    print_fn(
                                        f"[INFO] Konsola Windows usunęła niewidoczne znaki przy wklejaniu — automatycznie wczytano pełny steganogram z pliku '{cand}'."
                                    )
                                    return hint_content
                        print_fn(
                            f"[BŁĄD] Podany tekst nie zawiera niewidocznych znaków StegoCrypt (kopiowanie z okna konsoli Windows usuwa znaki Zero-Width). Użyj opcji [1] Wczytaj z pliku (np. {file_hint})."
                        )
                        break
                return text
        elif choice == file_choice:
            while True:
                raw_path = input_fn(f"Podaj ścieżkę do pliku [Enter = {file_hint}, lub '0' aby wrócić]: ")
                if raw_path.strip() == "0":
                    break
                if not raw_path.strip():
                    raw_path = file_hint
                try:
                    content = _read_text_file_safe(raw_path)
                except ValueError as e:
                    print_fn(f"[BŁĄD] {e}")
                    continue
                if not content.strip():
                    print_fn(f"[BŁĄD] {allow_blank_warning}")
                    continue
                return _resolve_extract_file_fallback(raw_path, content, file_hint, prefer_file, print_fn)
        else:
            print_fn(f"[BŁĄD] Nieprawidłowy wybór '{choice}'. Wpisz 1, 2 lub 0.")


def _interactive_hide(input_fn=input, print_fn=print, getpass_fn=getpass.getpass) -> None:
    """Krok po kroku: ukrywanie i szyfrowanie tajnej wiadomości."""
    print_fn("\n==========================================")
    print_fn(" KROK PO KROKU: UKRYWANIE WIADOMOŚCI")
    print_fn("==========================================")

    carrier = _prompt_interactive_source(
        label="Krok 1/4: Tekst nośny (widoczny dla innych)",
        file_hint="nosnik.txt",
        allow_blank_warning="Tekst nośny nie może być pusty.",
        input_fn=input_fn,
        print_fn=print_fn,
        prefer_file=False,
    )
    if carrier is None:
        return

    secret = _prompt_interactive_source(
        label="Krok 2/4: Tajna wiadomość do ukrycia",
        file_hint="tajne.txt",
        allow_blank_warning="Tajna wiadomość nie może być pusta.",
        input_fn=input_fn,
        print_fn=print_fn,
        prefer_file=False,
    )
    if secret is None:
        return

    print_fn("\n--- Krok 3/4: Ustalenie hasła ---")
    password = _prompt_interactive_password_pair(
        input_fn=input_fn,
        print_fn=print_fn,
        getpass_fn=getpass_fn,
    )
    if password is None:
        return

    try:
        stego_text = hide_secret(carrier, secret, password)
    except Exception as e:
        print_fn(f"[BŁĄD] Ukrywanie nie powiodło się: {e}")
        return

    print_fn("\n--- Krok 4/4: Zapis lub wyświetlenie wyniku ---")
    while True:
        print_fn("[1] Zapisz do pliku (zalecane, np. wynik.txt)")
        print_fn("[2] Wyświetl zamaskowany tekst na ekranie")
        out_choice = input_fn("Twój wybór [1/2]: ").lstrip("\ufeff").strip()

        if out_choice == "1":
            raw_out = input_fn("Podaj nazwę pliku wyjściowego [Enter = wynik.txt]: ")
            target_path = raw_out.strip() or "wynik.txt"
            try:
                saved_path = _write_text_file_safe(target_path, stego_text)
            except ValueError as e:
                print_fn(f"[BŁĄD] {e}")
                continue
            global _LAST_STEGO_FILE
            _LAST_STEGO_FILE = os.path.abspath(saved_path)
            print_fn(f"\n[OK] Zamaskowany tekst pomyślnie zapisano do pliku: {saved_path} ({_LAST_STEGO_FILE})")
            print_fn("[WSKAZÓWKA] Aby odszyfrować, w menu [2] wskaż ten plik wyjściowy (lub naciśnij sam Enter dla wynik.txt).")
            print_fn("[WSKAZÓWKA] Wysyłaj ten plik jako załącznik, aby komunikatory nie usunęły niewidocznych znaków.")
            return
        if out_choice == "2":
            print_fn("\n=== ZAMASKOWANY TEKST ===")
            print_fn(stego_text)
            print_fn("\n[WSKAZÓWKA] Kopiowanie przez niektóre komunikatory może usunąć znaki Zero-Width — najbezpieczniej zapisać wynik do pliku .txt.")
            return
        print_fn(f"[BŁĄD] Nieprawidłowy wybór '{out_choice}'. Wybierz 1 lub 2.")


def _interactive_extract(input_fn=input, print_fn=print, getpass_fn=getpass.getpass) -> None:
    """Krok po kroku: wyodrębnianie i odszyfrowywanie ukrytej wiadomości."""
    print_fn("\n==========================================")
    print_fn(" KROK PO KROKU: ODSZYFROWANIE WIADOMOŚCI")
    print_fn("==========================================")

    stego_text = _prompt_interactive_source(
        label="Krok 1/3: Źródło zamaskowanego tekstu",
        file_hint="wynik.txt",
        allow_blank_warning="Zamaskowany tekst nie może być pusty.",
        input_fn=input_fn,
        print_fn=print_fn,
        prefer_file=True,
    )
    if stego_text is None:
        return

    print_fn("\n--- Krok 2/3: Hasło deszyfrujące ---")
    while True:
        try:
            password = _read_interactive_password(
                "Podaj hasło deszyfrujące (lub wpisz '0' aby wrócić): ",
                input_fn=input_fn,
                getpass_fn=getpass_fn,
            )
        except ValueError as e:
            print_fn(f"[BŁĄD] {e} Spróbuj ponownie.")
            continue
        if password == "0":
            return
        break

    print_fn("\n--- Krok 3/3: Wynik deszyfrowania ---")
    try:
        secret = extract_secret(stego_text, password)
    except Exception as e:
        print_fn(f"[BŁĄD] Deszyfrowanie nie powiodło się: {e}")
        return

    print_fn("\n=== ODSZYFROWANA WIADOMOŚĆ ===")
    print_fn(secret)

    save_ans = input_fn("\nCzy zapisać odszyfrowaną wiadomość do pliku? [t/N]: ").lstrip("\ufeff").strip().lower()
    if save_ans in ("t", "tak", "y", "yes"):
        while True:
            raw_out = input_fn("Podaj nazwę pliku wyjściowego [Enter = odszyfrowana.txt]: ")
            target_path = raw_out.strip() or "odszyfrowana.txt"
            try:
                saved_path = _write_text_file_safe(target_path, secret)
            except ValueError as e:
                print_fn(f"[BŁĄD] {e}")
                continue
            print_fn(f"[OK] Odszyfrowaną treść zapisano do: {saved_path}")
            break


def _print_interactive_guide(print_fn=print) -> None:
    """Wyświetla prostą instrukcję obsługi dla osób nietechnicznych."""
    print_fn("\n=== KRÓTKA INSTRUKCJA OBSŁUGI STEGOCRYPT ===")
    print_fn("1. Program ukrywa zaszyfrowaną wiadomość wewnątrz zwykłego tekstu (np. e-maila).")
    print_fn("2. Gołym okiem tekst wygląda identycznie, a odczyt wymaga poprawnego hasła.")
    print_fn("3. Aby ukryć wiadomość, wybierz [1] w menu głównym i postępuj według kroków na ekranie.")
    print_fn("4. Najbezpieczniej zapisywać wynik do pliku .txt i przesyłać go jako załącznik")
    print_fn("   (komunikatory typu Messenger, Slack lub Discord mogą usuwać niewidoczne znaki).")
    print_fn("5. Aby odczytać wiadomość z otrzymanego pliku, wybierz [2] w menu głównym.")


def run_interactive_mode(input_fn=input, print_fn=print, getpass_fn=getpass.getpass) -> int:
    """
    Przyjazne, interaktywne menu konsolowe StegoCrypt dla użytkowników nietechnicznych.
    Zwraca kod wyjścia (0 przy poprawnym wyjściu lub przerwaniu Ctrl+C / EOF).
    """
    print_fn("====================================================")
    print_fn("   StegoCrypt - Bezpieczne Ukrywanie Wiadomości")
    print_fn("====================================================")
    print_fn("Ukryj i zaszyfruj poufną wiadomość wewnątrz zwykłego tekstu.")

    try:
        while True:
            print_fn("\n--- MENU GŁÓWNE ---")
            print_fn("[1] Ukryj i zaszyfruj tajną wiadomość")
            print_fn("[2] Wyodrębnij i odszyfruj ukrytą wiadomość")
            print_fn("[3] Pokaz działania (Demo)")
            print_fn("[4] Krótka instrukcja obsługi")
            print_fn("[0] Zakończ program")

            choice = input_fn("\nWybierz opcję [0-4]: ").lstrip("\ufeff").strip()
            if choice == "1":
                _interactive_hide(input_fn=input_fn, print_fn=print_fn, getpass_fn=getpass_fn)
            elif choice == "2":
                _interactive_extract(input_fn=input_fn, print_fn=print_fn, getpass_fn=getpass_fn)
            elif choice == "3":
                print_fn("")
                _run_demo(print_fn=print_fn)
            elif choice == "4":
                _print_interactive_guide(print_fn=print_fn)
            elif choice == "0":
                print_fn("Do widzenia!")
                return 0
            else:
                print_fn(f"[BŁĄD] Nieprawidłowy wybór '{choice}'. Wpisz cyfrę od 0 do 4.")
    except (KeyboardInterrupt, EOFError):
        print_fn("\n[ANULOWANO] Zakończono tryb interaktywny.")
        return 0


def main():
    parser = argparse.ArgumentParser(
        description="StegoCrypt: Uwierzytelnione szyfrowanie i steganografia w znakach Zero-Width Unicode.",
        epilog="Przyjazny tryb interaktywny (krok po kroku): python cybersec.py --interactive",
    )
    parser.add_argument(
        "-I",
        "--interactive",
        "--menu",
        action="store_true",
        help="Uruchom przyjazny tryb interaktywny (menu krok po kroku)",
    )
    subparsers = parser.add_subparsers(dest="command", help="Dostępne polecenia: hide, extract, demo")

    # hide
    hide_parser = subparsers.add_parser("hide", help="Ukryj zaszyfrowaną wiadomość w tekście nośnym")
    # [ARCHITEKTURA CLI / MUTUALLY EXCLUSIVE GROUPS]:
    # Grupy wzajemnie wykluczające się gwarantują, że użytkownik nie poda sprzecznych parametrów
    # (np. jednoczesnego tekstu w wierszu poleceń i ścieżki do pliku).
    carrier_group = hide_parser.add_mutually_exclusive_group()
    carrier_group.add_argument("-c", "--carrier", help="Tekst nośny w linii poleceń")
    carrier_group.add_argument("-cf", "--carrier-file", help="Plik z tekstem nośnym")

    secret_group = hide_parser.add_mutually_exclusive_group()
    secret_group.add_argument("-s", "--secret", help="Tajna wiadomość w linii poleceń")
    secret_group.add_argument("-sf", "--secret-file", help="Plik z tajną wiadomością")

    hide_parser.add_argument("-p", "--password", help="Hasło szyfrujące (opcjonalne, domyślnie monit)")
    hide_parser.add_argument("-o", "--output", help="Plik wyjściowy na zamaskowany tekst")

    # extract
    extract_parser = subparsers.add_parser("extract", help="Wyodrębnij i odszyfruj ukrytą wiadomość z tekstu")
    input_group = extract_parser.add_mutually_exclusive_group()
    input_group.add_argument("-t", "--text", help="Zamaskowany tekst w linii poleceń")
    input_group.add_argument("-i", "--input", help="Plik z zamaskowanym tekstem")

    extract_parser.add_argument("-p", "--password", help="Hasło deszyfrujące (opcjonalne, domyślnie monit)")
    extract_parser.add_argument("-o", "--output", help="Plik wyjściowy na odszyfrowaną treść")

    # demo
    subparsers.add_parser("demo", help="Uruchom wbudowany pokaz działania")

    args = parser.parse_args()

    if args.interactive:
        sys.exit(run_interactive_mode())

    # Domyślne zachowanie: brak podkomendy wyświetla pomoc i kończy działanie kodem 0
    if not args.command:
        parser.print_help()
        sys.exit(0)

    # [ODPORNOŚĆ I/O NA BŁĘDY KODOWANIA I BRAKU PLIKÓW]:
    # Weryfikacja istnienia plików przed ich otwarciem oraz jawne kodowanie UTF-8
    # chroni przed awarią przy specyficznych ustawieniach regionalnych OS.
    if args.command == "hide":
        carrier = ""
        if args.carrier_file:
            if not os.path.exists(args.carrier_file):
                sys.exit(f"Błąd: Plik nośny '{args.carrier_file}' nie istnieje.")
            try:
                with open(args.carrier_file, "r", encoding="utf-8") as f:
                    carrier = f.read()
            except (OSError, UnicodeDecodeError) as e:
                sys.exit(f"[BŁĄD] Błąd operacji na pliku: {e}")
        elif args.carrier is not None:
            carrier = args.carrier
        else:
            sys.exit("Błąd: Podaj tekst nośny za pomocą -c lub -cf.")

        secret = ""
        if args.secret_file:
            if not os.path.exists(args.secret_file):
                sys.exit(f"Błąd: Plik z tajną wiadomością '{args.secret_file}' nie istnieje.")
            try:
                with open(args.secret_file, "r", encoding="utf-8") as f:
                    secret = f.read().lstrip("\ufeff")
            except (OSError, UnicodeDecodeError) as e:
                sys.exit(f"[BŁĄD] Błąd operacji na pliku: {e}")
        elif args.secret is not None:
            secret = args.secret
        else:
            sys.exit("Błąd: Podaj tajną wiadomość za pomocą -s lub -sf.")

        password = _get_password(args.password, "Podaj hasło szyfrujące: ")
        try:
            result = hide_secret(carrier, secret, password)
        except Exception as e:
            sys.exit(f"[BŁĄD] Ukrywanie nie powiodło się: {e}")

        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(result)
            except (OSError, UnicodeEncodeError) as e:
                sys.exit(f"[BŁĄD] Błąd operacji na pliku: {e}")
            print(f"[OK] Zamaskowany tekst pomyślnie zapisano do: {args.output}")
        else:
            print("\n=== ZAMASKOWANY TEKST (SKOPIUJ GO LUB UŻYJ FLAGI -o DO ZAPISU) ===")
            print(result)
            print("\n[WSKAZÓWKA] Aby zapisać zamaskowany tekst do pliku, dodaj: -o <nazwa_pliku>")

    elif args.command == "extract":
        stego_text = ""
        if args.input:
            if not os.path.exists(args.input):
                sys.exit(f"Błąd: Plik '{args.input}' nie istnieje. Najpierw utwórz go poleceniem 'hide -o {args.input}'.")
            try:
                with open(args.input, "r", encoding="utf-8") as f:
                    stego_text = f.read()
            except (OSError, UnicodeDecodeError) as e:
                sys.exit(f"[BŁĄD] Błąd operacji na pliku: {e}")
        elif args.text is not None:
            stego_text = args.text
        else:
            sys.exit("Błąd: Podaj tekst wejściowy za pomocą -t lub -i.")

        password = _get_password(args.password, "Podaj hasło deszyfrujące: ")
        try:
            secret = extract_secret(stego_text, password)
        except Exception as e:
            sys.exit(f"[BŁĄD] Deszyfrowanie nie powiodło się: {e}")

        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(secret)
            except (OSError, UnicodeEncodeError) as e:
                sys.exit(f"[BŁĄD] Błąd operacji na pliku: {e}")
            print(f"[OK] Odszyfrowaną treść zapisano do: {args.output}")
        else:
            print("\n=== ODSZYFROWANA WIADOMOŚĆ ===")
            print(secret)

    elif args.command == "demo":
        _run_demo()

    else:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
