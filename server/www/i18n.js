(function() {
  var T = {
    en: {
      hero_subtitle: "Send files between devices with end-to-end encryption. No registration, no cloud storage, no copies on the server.",
      badge_no_reg: "No registration",
      badge_5gb: "Up to 5 GB",
      features_title: "Why SecureShare?",
      features_sub: "Built for those who value privacy and simplicity",
      feat_e2e_title: "End-to-end encryption",
      feat_e2e_desc: "X25519 key exchange + AES-256-GCM. The server only sees ciphertext \u2014 never your data.",
      feat_noreg_title: "No registration",
      feat_noreg_desc: "No account, email, or phone needed. Just open the app and share the session code.",
      feat_5gb_title: "Up to 5 GB",
      feat_5gb_desc: "Transfer large files without cloud service limits. Interrupted transfer resumption included.",
      feat_reconnect_title: "Auto-reconnect",
      feat_reconnect_desc: "Lost connection? The app will automatically reconnect and resume from where it left off.",
      feat_verify_title: "Verification",
      feat_verify_desc: "Verification code ensures you\u2019re communicating with the right person. MITM attack protection.",
      feat_nocloud_title: "No cloud storage",
      feat_nocloud_desc: "The relay only forwards encrypted data in real time and stores nothing \u2014 no copy of your file remains after the transfer.",
      how_title: "How does it work?",
      how_sub: "Three simple steps \u2014 and your file is secure",
      step1_title: "Sender creates a session",
      step1_desc: "Click \u201cSend\u201d, choose a file. The app generates a unique 8-character session code.",
      step2_title: "Receiver connects",
      step2_desc: "Enter the code in your app. Both devices exchange keys and verify the connection.",
      step3_title: "File is transferred",
      step3_desc: "Data is encrypted on the sender\u2019s device and decrypted only on the receiver\u2019s. The server sees only noise.",
      sec_title: "Security first",
      sec_sub: "Every aspect is designed with privacy in mind",
      sec_x25519: "Elliptic-curve Diffie-Hellman for generating a shared key without transmitting secrets over the network.",
      sec_aes_title: "AES-256-GCM with AAD",
      sec_aes: "Authenticated encryption. Session code is bound as Associated Data \u2014 prevents ciphertext substitution.",
      sec_sha_title: "SHA-256 integrity check",
      sec_sha: "Every transferred file is verified by hash. Even a single changed byte will be detected.",
      sec_tls_title: "TLS 1.3 transport",
      sec_tls: "WebSocket over WSS with automatic Let\u2019s Encrypt certificate. Double layer of encryption.",
      sec_zk_title: "Zero-knowledge server",
      sec_zk: "The relay server never sees file contents, file names or session codes \u2014 only a room ID the code cannot be recovered from. No content logs whatsoever.",
      sec_oss_title: "Open source",
      sec_oss: "All code is available on GitHub. Review, audit, and suggest improvements.",
      cta_title: "Ready to transfer files securely?",
      cta_sub: "Download SecureShare for free. No registration, no limits.",
      changelog_title: "Development history",
      changelog_sub: "The project is actively evolving \u2014 each version makes file transfer more secure and convenient",
      date_feb_2026: "February 2026",
      date_jan_2026: "January 2026",
      android_note: "Android 7.0 or newer: open the downloaded file and allow the installation when the phone asks. Works with SecureShare 4.x on a computer.",
      android_cert: "APK signing certificate (SHA-256):",
      tag_android: "Android",
      cl_a100_1: "First Android version: send and receive files up to 5 GB, works with SecureShare 4.x on a computer",
      cl_a100_2: "Send from any app via “Share”; invitation links open the app with the code filled in",
      cl_a100_3: "Transfers continue with the screen off; progress and Cancel in the notification; auto-reconnect and resume",
      cl_a100_4: "Tested automatically on an emulator together with the desktop app",
      tag_security: "Security",
      tag_major: "Major release",
      tag_features: "Features",
      tag_first_release: "First release",
      date_oct_2026: "October 2026",
      date_dec_2026: "December 2026",
      cl_402_1: "After an automatic update from 4.0.0 or 4.0.1 the new version no longer crashes on its first start",
      cl_402_2: "A network error during an update is no longer reported as a missing release signature",
      cl_401_1: "Protection against “decompression bombs”: a file chunk that unpacks to more than its size is rejected instead of filling gigabytes of memory and disk",
      cl_401_2: "Auto-update installs only a newer version: an old signed version can no longer be passed off as a new one",
      cl_401_3: "Server: a single address can no longer exhaust its memory and stop other people’s transfers",
      cl_400_1: "Not compatible with 3.x \u2014 both sides need 4.0 to transfer files",
      cl_400_2: "Protocol v2: even a compromised server cannot intercept a transfer unnoticed (commit-then-reveal, 40-bit verification code)",
      cl_400_3: "The server no longer receives the session code \u2014 only a room ID the code cannot be recovered from",
      cl_400_4: "Updates signed by the author (Ed25519): only signed versions are installed",
      cl_400_5: "German interface language, switch languages without restarting",
      cl_400_6: "Files with the same name are never overwritten \u2014 the new one is saved as \u201cname (1)\u201d",
      cl_400_7: "Privacy switches in Diagnostics: crash reports and statistics",
      cl_400_8: "~300 automated tests on Windows and Linux, including the UI; releases are built only from a green suite",
      cl_331_1: "Comprehensive security audit: 87 tests, 6 vulnerabilities fixed",
      cl_331_2: "Protection against IP spoofing, CRLF injection, memory DoS",
      cl_331_3: "CVE-2026-26007 \u2014 cryptographic library updates",
      cl_331_4: "pip-audit in CI \u2014 automatic CVE monitoring",
      cl_331_5: "Reliable auto-update: rename+copy instead of bat script",
      cl_331_6: "Protection against updating from archive/temp folders",
      cl_331_7: "UI redesign: toolbar with labeled buttons, new help sections",
      cl_331_8: "CI build compatibility: pinned Python 3.12.10 + PyInstaller 6.19.0",
      cl_330_1: "Auto-update with SHA-256 verification and integrity check",
      cl_330_2: "Anonymous telemetry and crash reporting",
      cl_330_3: "Admin dashboard with charts and statistics",
      cl_330_4: "Donation support via Ko-fi",
      cl_330_5: "CI/CD split into 4 independent workflows",
      cl_330_6: "MIT license \u2014 fully open source",
      cl_32_1: "Linux build \u2014 cross-platform support",
      cl_32_2: "Auto-reconnect on connection loss",
      cl_32_3: "Interrupted transfer resumption (resume)",
      cl_32_4: "Landing page for relay server",
      cl_32_5: "DNS retry \u2014 more stable connections",
      cl_30_1: "E2E encryption: X25519 + AES-256-GCM + SHA-256",
      cl_30_2: "VPS relay server with Docker + Caddy + TLS 1.3",
      cl_30_3: "User-friendly GUI with progress bar and verification",
      cl_30_4: "CI/CD: automated build, tests, deployment",
      cl_30_5: "Pentest and basic security hardening",
      cl_30_6: "Documentation for users and developers",
      all_releases: "All releases on GitHub",
      support_title: "Support the project",
      support_text1: "SecureShare is a <strong>free open-source project</strong> created by one person in their spare time. Server, domain, and development cost money, and motivation needs your support.",
      support_text2: "Every cup of coffee helps keep the relay server online, improve security, and add new features. Even a small donation is a signal that this project matters to people.",
      support_server: "Server",
      support_server_desc: "Relay runs 24/7 for you",
      support_security: "Security",
      support_security_desc: "Audits, updates, patches",
      support_dev: "Development",
      support_dev_desc: "New platforms and features",
      support_btn: "Buy me a coffee",
      support_note: "You can also star us on <a href=\"https://github.com/artmarchenko/SecureShare\" target=\"_blank\" rel=\"noopener\">GitHub</a> \u2014 it\u2019s free and very motivating!",
      footer_docs: "Documentation",
      footer_devs: "For developers",
      footer_changelog: "What\u2019s new",
      footer_bug: "Report a bug",
      footer_support: "Support"
    },
    de: {
      hero_subtitle: "Dateien zwischen Ger\u00e4ten mit Ende-zu-Ende-Verschl\u00fcsselung \u00fcbertragen. Ohne Registrierung, ohne Cloud-Speicher, ohne Kopien auf dem Server.",
      badge_no_reg: "Ohne Registrierung",
      badge_5gb: "Bis zu 5 GB",
      features_title: "Warum SecureShare?",
      features_sub: "Entwickelt f\u00fcr alle, die Privatsph\u00e4re und Einfachheit sch\u00e4tzen",
      feat_e2e_title: "Ende-zu-Ende-Verschl\u00fcsselung",
      feat_e2e_desc: "X25519-Schl\u00fcsselaustausch + AES-256-GCM. Der Server sieht nur Chiffretext \u2014 niemals Ihre Daten.",
      feat_noreg_title: "Ohne Registrierung",
      feat_noreg_desc: "Kein Konto, keine E-Mail, kein Telefon n\u00f6tig. Einfach die App \u00f6ffnen und den Sitzungscode teilen.",
      feat_5gb_title: "Bis zu 5 GB",
      feat_5gb_desc: "Gro\u00dfe Dateien ohne Cloud-Beschr\u00e4nkungen \u00fcbertragen. Wiederaufnahme unterbrochener \u00dcbertragungen inklusive.",
      feat_reconnect_title: "Auto-Reconnect",
      feat_reconnect_desc: "Verbindung verloren? Die App verbindet sich automatisch wieder und setzt dort fort, wo sie aufgeh\u00f6rt hat.",
      feat_verify_title: "Verifizierung",
      feat_verify_desc: "Der Verifizierungscode stellt sicher, dass Sie mit der richtigen Person kommunizieren. Schutz vor MITM-Angriffen.",
      feat_nocloud_title: "Kein Cloud-Speicher",
      feat_nocloud_desc: "Der Relay leitet verschl\u00fcsselte Daten nur in Echtzeit weiter und speichert nichts \u2014 nach der \u00dcbertragung bleibt keine Kopie Ihrer Datei.",
      how_title: "Wie funktioniert es?",
      how_sub: "Drei einfache Schritte \u2014 und Ihre Datei ist sicher",
      step1_title: "Absender erstellt eine Sitzung",
      step1_desc: "Klicken Sie auf \u201eSenden\u201c, w\u00e4hlen Sie eine Datei. Die App generiert einen einzigartigen 8-stelligen Sitzungscode.",
      step2_title: "Empf\u00e4nger verbindet sich",
      step2_desc: "Geben Sie den Code in Ihrer App ein. Beide Ger\u00e4te tauschen Schl\u00fcssel aus und verifizieren die Verbindung.",
      step3_title: "Datei wird \u00fcbertragen",
      step3_desc: "Die Daten werden auf dem Ger\u00e4t des Absenders verschl\u00fcsselt und nur beim Empf\u00e4nger entschl\u00fcsselt. Der Server sieht nur Rauschen.",
      sec_title: "Sicherheit an erster Stelle",
      sec_sub: "Jeder Aspekt wurde mit Blick auf Privatsph\u00e4re entwickelt",
      sec_x25519: "Elliptische-Kurven-Diffie-Hellman zur Erzeugung eines gemeinsamen Schl\u00fcssels ohne \u00dcbertragung von Geheimnissen \u00fcber das Netzwerk.",
      sec_aes_title: "AES-256-GCM mit AAD",
      sec_aes: "Authentifizierte Verschl\u00fcsselung. Der Sitzungscode ist als Associated Data gebunden \u2014 verhindert Chiffretext-Substitution.",
      sec_sha_title: "SHA-256 Integrit\u00e4tspr\u00fcfung",
      sec_sha: "Jede \u00fcbertragene Datei wird per Hash verifiziert. Selbst ein einziges ge\u00e4ndertes Byte wird erkannt.",
      sec_tls_title: "TLS 1.3 Transport",
      sec_tls: "WebSocket \u00fcber WSS mit automatischem Let\u2019s-Encrypt-Zertifikat. Doppelte Verschl\u00fcsselungsschicht.",
      sec_zk_title: "Zero-Knowledge-Server",
      sec_zk: "Der Relay-Server sieht weder Dateiinhalte noch Dateinamen noch Sitzungscodes \u2014 nur eine Raum-ID, aus der sich der Code nicht ableiten l\u00e4sst. Keinerlei Inhalts-Logs.",
      sec_oss_title: "Open Source",
      sec_oss: "Der gesamte Code ist auf GitHub verf\u00fcgbar. Pr\u00fcfen, auditieren und Verbesserungen vorschlagen.",
      cta_title: "Bereit, Dateien sicher zu \u00fcbertragen?",
      cta_sub: "Laden Sie SecureShare kostenlos herunter. Ohne Registrierung, ohne Einschr\u00e4nkungen.",
      changelog_title: "Entwicklungsgeschichte",
      changelog_sub: "Das Projekt entwickelt sich aktiv weiter \u2014 jede Version macht den Dateitransfer sicherer und komfortabler",
      date_feb_2026: "Februar 2026",
      date_jan_2026: "Januar 2026",
      android_note: "Android 7.0 oder neuer: Heruntergeladene Datei öffnen und die Installation erlauben, wenn das Telefon fragt. Funktioniert mit SecureShare 4.x auf dem Computer.",
      android_cert: "APK-Signaturzertifikat (SHA-256):",
      tag_android: "Android",
      cl_a100_1: "Erste Android-Version: Dateien bis 5 GB senden und empfangen, kompatibel mit SecureShare 4.x auf dem Computer",
      cl_a100_2: "Senden aus jeder App über „Teilen“; Einladungslinks öffnen die App mit eingetragenem Code",
      cl_a100_3: "Übertragung läuft bei ausgeschaltetem Bildschirm weiter; Fortschritt und Abbrechen in der Benachrichtigung; automatische Wiederverbindung und Fortsetzen",
      cl_a100_4: "Automatisch auf einem Emulator getestet, zusammen mit der Desktop-App",
      tag_security: "Sicherheit",
      tag_major: "Gro\u00dfes Release",
      tag_features: "Features",
      tag_first_release: "Erstes Release",
      date_oct_2026: "Oktober 2026",
      date_dec_2026: "Dezember 2026",
      cl_402_1: "Nach einem automatischen Update von 4.0.0 oder 4.0.1 stürzt die neue Version beim ersten Start nicht mehr ab",
      cl_402_2: "Ein Netzwerkfehler beim Update wird nicht mehr als fehlende Signatur der Version gemeldet",
      cl_401_1: "Schutz vor „Dekompressionsbomben“: Ein Dateiblock, der sich größer als angegeben entpackt, wird verworfen, statt Gigabytes an Speicher und Festplatte zu füllen",
      cl_401_2: "Automatische Updates installieren nur eine neuere Version: Eine alte signierte Version lässt sich nicht mehr als neue ausgeben",
      cl_401_3: "Server: Eine einzelne Adresse kann seinen Speicher nicht mehr erschöpfen und fremde Übertragungen stoppen",
      cl_400_1: "Nicht kompatibel mit 3.x \u2014 beide Seiten brauchen 4.0",
      cl_400_2: "Protokoll v2: selbst ein kompromittierter Server kann eine \u00dcbertragung nicht unbemerkt abfangen (Commit-then-Reveal, 40-Bit-Pr\u00fcfcode)",
      cl_400_3: "Der Server erh\u00e4lt den Sitzungscode nicht mehr \u2014 nur eine Raum-ID, aus der er sich nicht ableiten l\u00e4sst",
      cl_400_4: "Vom Autor signierte Updates (Ed25519): nur signierte Versionen werden installiert",
      cl_400_5: "Deutsche Oberfl\u00e4che, Sprachwechsel ohne Neustart",
      cl_400_6: "Gleichnamige Dateien werden nie \u00fcberschrieben \u2014 die neue wird als \u201eName (1)\u201c gespeichert",
      cl_400_7: "Datenschutz-Schalter in der Diagnose: Absturzberichte und Statistik",
      cl_400_8: "~300 automatisierte Tests unter Windows und Linux inkl. Oberfl\u00e4che; Releases nur aus gr\u00fcnen Testl\u00e4ufen",
      cl_331_1: "Umfassendes Sicherheitsaudit: 87 Tests, 6 behobene Schwachstellen",
      cl_331_2: "Schutz vor IP-Spoofing, CRLF-Injection, Memory-DoS",
      cl_331_3: "CVE-2026-26007 \u2014 Aktualisierung kryptografischer Bibliotheken",
      cl_331_4: "pip-audit in CI \u2014 automatische CVE-\u00dcberwachung",
      cl_331_5: "Zuverl\u00e4ssiges Auto-Update: Rename+Copy statt Bat-Skript",
      cl_331_6: "Schutz vor Updates aus Archiv-/Temp-Ordnern",
      cl_331_7: "UI-Redesign: Symbolleiste mit beschrifteten Buttons, neue Hilfe-Abschnitte",
      cl_331_8: "CI-Build-Kompatibilit\u00e4t: Python 3.12.10 + PyInstaller 6.19.0 gepinnt",
      cl_330_1: "Auto-Update mit SHA-256-Verifizierung und Integrit\u00e4tspr\u00fcfung",
      cl_330_2: "Anonyme Telemetrie und Crash-Reporting",
      cl_330_3: "Admin-Dashboard mit Diagrammen und Statistiken",
      cl_330_4: "Spendenunterst\u00fctzung \u00fcber Ko-fi",
      cl_330_5: "CI/CD in 4 unabh\u00e4ngige Workflows aufgeteilt",
      cl_330_6: "MIT-Lizenz \u2014 vollst\u00e4ndig Open Source",
      cl_32_1: "Linux-Build \u2014 plattform\u00fcbergreifende Unterst\u00fctzung",
      cl_32_2: "Auto-Reconnect bei Verbindungsverlust",
      cl_32_3: "Wiederaufnahme unterbrochener \u00dcbertragungen (Resume)",
      cl_32_4: "Landingpage f\u00fcr den Relay-Server",
      cl_32_5: "DNS-Retry \u2014 stabilere Verbindungen",
      cl_30_1: "E2E-Verschl\u00fcsselung: X25519 + AES-256-GCM + SHA-256",
      cl_30_2: "VPS-Relay-Server mit Docker + Caddy + TLS 1.3",
      cl_30_3: "Benutzerfreundliche GUI mit Fortschrittsanzeige und Verifizierung",
      cl_30_4: "CI/CD: automatischer Build, Tests, Deployment",
      cl_30_5: "Pentest und grundlegende Sicherheitsh\u00e4rtung",
      cl_30_6: "Dokumentation f\u00fcr Benutzer und Entwickler",
      all_releases: "Alle Releases auf GitHub",
      support_title: "Unterst\u00fctzen Sie das Projekt",
      support_text1: "SecureShare ist ein <strong>kostenloses Open-Source-Projekt</strong>, das von einer Person in der Freizeit entwickelt wird. Server, Domain und Entwicklung kosten Geld, und Motivation braucht Ihre Unterst\u00fctzung.",
      support_text2: "Jede Tasse Kaffee hilft, den Relay-Server online zu halten, die Sicherheit zu verbessern und neue Features hinzuzuf\u00fcgen. Selbst eine kleine Spende ist ein Zeichen, dass dieses Projekt Menschen wichtig ist.",
      support_server: "Server",
      support_server_desc: "Relay l\u00e4uft 24/7 f\u00fcr Sie",
      support_security: "Sicherheit",
      support_security_desc: "Audits, Updates, Patches",
      support_dev: "Entwicklung",
      support_dev_desc: "Neue Plattformen und Features",
      support_btn: "Einen Kaffee spendieren",
      support_note: "Sie k\u00f6nnen uns auch einen Stern auf <a href=\"https://github.com/artmarchenko/SecureShare\" target=\"_blank\" rel=\"noopener\">GitHub</a> geben \u2014 das ist kostenlos und sehr motivierend!",
      footer_docs: "Dokumentation",
      footer_devs: "F\u00fcr Entwickler",
      footer_changelog: "Was gibt\u2019s Neues",
      footer_bug: "Fehler melden",
      footer_support: "Unterst\u00fctzen"
    }
  };

  var TITLES = {
    uk: "SecureShare \u2014 \u0411\u0435\u0437\u043f\u0435\u0447\u043d\u0430 \u043f\u0435\u0440\u0435\u0434\u0430\u0447\u0430 \u0444\u0430\u0439\u043b\u0456\u0432",
    en: "SecureShare \u2014 Secure File Transfer",
    de: "SecureShare \u2014 Sichere Datei\u00fcbertragung"
  };

  var LANG_CODES = { uk: "uk", en: "en", de: "de" };

  var ukTexts = {};

  function cacheUk() {
    var els = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < els.length; i++) {
      ukTexts[els[i].getAttribute('data-i18n')] = els[i].innerHTML;
    }
  }

  function applyLang(lang) {
    var els = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < els.length; i++) {
      var key = els[i].getAttribute('data-i18n');
      if (lang === 'uk') {
        if (ukTexts[key]) els[i].innerHTML = ukTexts[key];
      } else if (T[lang] && T[lang][key]) {
        els[i].innerHTML = T[lang][key];
      }
    }
    document.documentElement.lang = LANG_CODES[lang] || lang;
    document.title = TITLES[lang] || TITLES['uk'];

    var btns = document.querySelectorAll('.lang-btn');
    for (var j = 0; j < btns.length; j++) {
      if (btns[j].getAttribute('data-lang') === lang) {
        btns[j].className = 'lang-btn active';
      } else {
        btns[j].className = 'lang-btn';
      }
    }
  }

  function setLang(lang) {
    try { localStorage.setItem('ss_lang', lang); } catch(e) {}
    applyLang(lang);
  }

  document.getElementById('btnUk').addEventListener('click', function() { setLang('uk'); });
  document.getElementById('btnEn').addEventListener('click', function() { setLang('en'); });
  document.getElementById('btnDe').addEventListener('click', function() { setLang('de'); });

  cacheUk();
  var saved = 'uk';
  try { saved = localStorage.getItem('ss_lang') || 'uk'; } catch(e) {}
  if (saved !== 'uk') applyLang(saved);
})();

