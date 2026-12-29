# Kontrola prywatności kodu i wydań

Nie utrwalaj prywatnych nazw użytkowników ani osobistych identyfikatorów w kodzie,
konfiguracji budowania i plikach dystrybucyjnych.

Kontrola CI automatycznie odrzuca utrwaloną nazwę właściciela repozytorium
(`GITHUB_REPOSITORY_OWNER`). Dodatkowe identyfikatory skonfiguruj w GitHub:
Settings → Secrets and variables → Actions → New repository secret,
nazwa `SWARM_FORBIDDEN_IDENTIFIERS`. Oddzielaj wartości przecinkiem, średnikiem
lub nową linią. Nie zapisuj wartości tego sekretu w kodzie.

Skaner korzysta z Unicode casefold i normalizacji NFKD, sprawdza UTF-8, UTF-16
LE/BE i nieparzyste offsety binariów. Kontroluje nazwy plików, śledzone pliki
oraz zawartość ZIP, JAR, APK, AAB i TAR (w tym obsługiwane kompresje).
Dla pakietów obsługiwane są również DEB/RPM przy dostępności odpowiednich
narzędzi oraz inspekcja instalatorów Inno/NSIS przy użyciu odpowiednio
innoextract/7-Zip lub kontroli instalacji z dowodem zgodności ZIP.
Przygotowany kod nie tłumaczy nazw ani nie rozpoznaje wszystkich homografów.
Bardzo krótkie ciągi mogą powodować fałszywe alarmy.
Skanowanie nie jest dowodem całkowitej anonimowości.

Lokalne uruchomienie (po ustawieniu wartości w środowisku procesu):

```sh
python3 -B -m unittest discover -s scripts/test -p test_private_identifiers.py
python3 -B scripts/check-private-identifiers.py --source .
python3 -B scripts/check-private-identifiers.py --artifacts dist
```

Można również przekazywać powtarzalny argument `--artifact ŚCIEŻKA` dla
konkretnych plików. Nieznane formaty binarne są sprawdzane bajtowo, nie
rozpakowywane; pełna kontrola DMG/AppImage wymaga osobnego sprawdzenia
zamontowanej/rozpakowanej zawartości. Podmoduły zewnętrzne nie są audytowane
jako kod tego repozytorium; sprawdzane są ich ścieżki oraz pliki konfiguracyjne.
Skaner nie przepisuje historii Git, nie usuwa istniejących wydań i nie analizuje
automatycznie zdalnych obiektów LFS ani dowolnie zagnieżdżonych formatów.
Kontrola nie obejmuje ręcznych publikacji omijających workflow ani starych
tagów zawierających poprzednie wersje workflow.

Aby wymusić przejście kontroli przed scaleniem, ustaw wymagany status check
`privacy-scanner` w regule ochrony odpowiedniej gałęzi. Bez tego sam workflow
sygnalizuje błąd, lecz GitHub może nadal pozwolić właścicielowi scalić PR.
