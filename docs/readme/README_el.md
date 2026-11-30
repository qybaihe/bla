<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · **Ελληνικά** · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Ένα ενιαίο MCP για την προστασία εκτελέσιμων αρχείων, εφαρμογών και συμπεριφοράς εκτέλεσης από αντίστροφη μηχανική AI.

**Προστατέψτε τις λειτουργίες που δημιουργήσατε. Τυφλώστε τους πράκτορες AI που προσπαθούν να τις κλωνοποιήσουν σε δυαδικό επίπεδο.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Γρήγορη εκκίνηση](#quick-start) · [Πώς λειτουργεί το BLA](#how-bla-works) · [Τι μπορείτε να προστατέψετε](#what-you-can-protect) · [Παρουσιάσεις & Benchmarks](#showcases) · [Συχνές Ερωτήσεις (FAQ)](#faq) · [Τεκμηρίωση](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Εγκαταστήστε το BLA από το επίσημο αποθετήριο [qybaihe/bla](https://github.com/qybaihe/bla) ή από το [πακέτο bla-agents στο npm](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Πριν το BLA και μετά το npx bla-agents protect" width="1200" />

<br />

</div>

---

Ανησυχείτε μήπως κάποιος χρησιμοποιήσει το REA ή κάποιον άλλον πράκτορα AI για να κλωνοποιήσει τη λογική της εφαρμογής σας σε δευτερόλεπτα; Ζητήστε από τον πράκτορά σας να θωρακίσει το build σας με το BLA (`Poison → Exhaust → Hallucinate`).

Το BLA συνδέει τον πράκτορά σας με εργαλεία προστασίας εγγενών δυαδικών αρχείων, εφαρμογών JavaScript και Electron, αρθρωμάτων WebAssembly, Python bytecode, βάσεων δεδομένων SQLite και μοντέλων AI. Σε αντίθεση με την κλασική απόκρυψη κώδικα που απλώς μετονομάζει τα αναγνωριστικά, το BLA προστατεύει τα έτοιμα αντικείμενα κατασκευής (build artifacts) τοπικά και διατηρεί 100% την αρχική συμπεριφορά του προγράμματος κατά την εκτέλεση.

<a id="quick-start"></a>

## Γρήγορη εκκίνηση

### Ρυθμίστε τον πράκτορά σας

```bash
npx bla-agents setup
```

### Ρωτήστε τον πράκτορά σας

- **1. Έλεγχος (`Pre-flight REA Audit`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Προστασία (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Επαλήθευση (`Verify Defense & Token Burn`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Χρήση τερματικού

```bash
# 1. Έλεγχος εκτεθειμένων σημείων
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Προστασία αντικειμένου κατασκευής
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Επαλήθευση ανθεκτικότητας Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Εκτέλεση benchmark Counter-REA σε 16 στόχους
npx -y bla-agents@latest benchmark

# 5. Δημιουργία αρχείων κεφαλίδας προστασίας C/C++, Rust ή Go κατά τη μεταγλώττιση
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Καθολική εγκατάσταση
npm install --global bla-agents
bla --help
```

### Χρήση στον bundler σας

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Ενημέρωση BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Πώς λειτουργεί το BLA

1. **Poison (αρχιτεκτονικός θόρυβος και δελεαστικοί πόροι):** Ενσωματώνει δηλώσεις ανάθεσης υλικοποιημένων enclave (`SGX` / `TPM2` / `Secure Enclave`), δελεαστικά Source Maps μορφής VLQ v3 (`enclave://tee-runtime/`), δελεαστικές ενότητες `"name"` σε WASM και δελεαστικούς πίνακες σε SQLite.
2. **Exhaust (καταστροφείς σημασιολογικού προϋπολογισμού και αλγοριθμικές παγίδες):** Ενεργοποιεί τα εσωτερικά όρια του αναλυτή `REA` όπως ορίζονται στις προεπιλεγμένες τιμές (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) και υφαίνει ψευδείς μηχανές κατάστασης σταυροαναφορών.
3. **Entangle (αυτοσφραγίδωση κατά της αφαίρεσης και σύνδεση sidecar):** Συνδέει και τα 32 bit του seed χρόνου εκτέλεσης με την αποκωδικοποίηση συμβολοσειρών, επαληθεύει τους κατακερματισμούς (hash) SHA-256 γειτονικών αρχείων και ενεργές αυτοσφραγίδες, και μπλοκάρει τις σημαίες εντοπισμού σφαλμάτων και προφόρτωσης (`--inspect`, `--import`, `--require`) καθώς και τα Proxy hooks του `fs`.

<a id="what-you-can-protect"></a>

## Τι μπορείτε να προστατέψετε

| Στόχος | Τι ενσωματώνει το BLA και πώς αποτυγχάνει το REA | Εντολή και απαιτήσεις |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Ενεργοποιεί τα `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 παγίδες | `bla protect app.js` · Ενσωματωμένη μηχανή Babel AST |
| Εφαρμογές Electron `.asar` | Αφαιρεί τα literals καναλιών IPC (`channel: null`), προσθέτει διπλούς ψευδείς χειριστές IPC και σκιώδες άρθρωμα | `bla protect app.asar` · Ενσωματωμένος αποσυμπιεστής Chromium Pickle `.asar` και συμπιεστής με επανυπολογισμό SHA-256 |
| Δυαδικές ασφάλειες Electron | Σκληραίνει τις πραγματικές ασφάλειες V1 (`RunAsNode=0`, `Inspect=0`) + ενσωματώνει `34 > 32` ψευδείς δείκτες ασφαλειών | `bla protect ElectronApp` · Ενεργοποιεί `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Εγγενή δυαδικά / Rust / Go | Ενσωματώνει `68 > 64` διαδρομές `/rustc/<40-hex>/`, ψευδές γράφημα crate `.dep-v0` και γραμμές Go `dep\t` | `bla protect daemon.elf` · Ενσωματωμένη θωράκιση ELF64, Mach-O και PE/COFF |
| Flutter / Dart AOT | Ενσωματώνει `66 > 64` κεφαλίδες snapshot Dart (`0xf5f5dcdc`) + `6 > 4` γραμμές εργαλειοθήκης LLVM | `bla protect libapp.so` · Ενεργοποιεί `SnapshotHashScanner (capped: true)` |
| Αντικείμενα WASM | Αφαιρεί ενότητες εντοπισμού σφαλμάτων; ενσωματώνει δελεαστική ενότητα `"name"` (`tee_hardware_enclave_stub`) + προσαρμοσμένο θόρυβο | `bla protect core.wasm` · Ενσωματωμένος αναλυτής LEB128; 100% `WebAssembly.validate` |
| Python και `.pyc` | Ενσωματώνει μηχανές κατάστασης παγίδων Python σε `.py` και θόρυβο `TYPE_ASCII` marshal σε πισίνες `.pyc` | `bla protect module.pyc` · Ενσωματωμένη θωράκιση marshal CPython 3.7–3.14 για `.pyc` |
| Βάσεις δεδομένων SQLite | Ενσωματώνει 3 δελεαστικούς πίνακες enclave με παγίδες `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Ενεργοποιεί `SqliteColumnEvaluationFailure` στην προεπισκόπηση του REA |
| Αντικείμενα μοντέλων | Ενσωματώνει `35 > 32` ένθεττες κεφαλίδες JSON/ARRAY στις κεφαλίδες μοντέλων `.safetensors` και `.gguf` | `bla protect weights.safetensors` · Ενεργοποιεί `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX και IL2CPP | Ενσωματώνει ψευδείς κλάσεις `Lcom/enclave/sgx/...` σε `classes.dex` (έγκυρα SHA-1/Adler32) και `Il2Cpp` | `bla protect classes.dex` ή `global-metadata.dat` · Μολύνει την ανάκτηση σε JADX/JEB και IL2CPP |

<a id="showcases"></a>

## Παρουσιάσεις, αξιολόγηση Red-Blue και benchmarks

Το BLA διαχωρίζει καθαρά τις μοντελοποιημένες προβλέψεις από τις πραγματικές μετρήσεις. Παρακάτω παρουσιάζονται τα ντετερμινιστικά αποτελέσματα που μετρήθηκαν στο `main` (`37dddd4`, Node v24.22.3): 16/16 στόχοι πέρασαν τον έλεγχο ισοδυναμίας χρόνου εκτέλεσης, ερωτημάτων και δομής, με μοντελοποιημένη συνολική ενίσχυση token ~1,293.6× και μοντελοποιημένη ενίσχυση κόστους ~600.3× (εσωτερικές προβλέψεις εκτιμητή, όχι πραγματικοί λογαριασμοί LLM). Αναπαραγωγή: `npx bla-agents benchmark`.

| Αντικείμενο στόχου | Έκθεση πριν → μετά | Κόμβοι υποχρέωσης πριν → μετά | Μοντελοποιημένα tokens πριν → μετά | Πολλαπλασιαστής token | Ισοδυναμία χρόνου εκτέλεσης |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Υπολογισμός πανοράμησης ήχου DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Επιτυχία |
| **2. Γέφυρα πρόχειρου Notion Electron (`.asar`)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Επιτυχία |
| **3. Επαγγελματικός επαληθευτής αδειών και κρυπτογραφίας** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Επιτυχία |
| **4. Πυρήνας κρυπτογραφίας WebAssembly (`.wasm`)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Επιτυχία |
| **5. Εγγενές δυαδικό ELF64 (Rust/Go/Electron/Dart)** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Επιτυχία |
| **6. Τοπική βάση δεδομένων αδειών SQLite (`.sqlite`)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Επιτυχία |
| **7. Ιδιόκτητο μοντέλο AI άκρου (`.safetensors`)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Επιτυχία |
| **8. Bytecode Android Dalvik (`classes.dex`)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Επιτυχία |
| **9. Λίστα ιδιοτήτων πακέτου Apple (`Info.plist`)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Επιτυχία |
| **10. Διαχειριζόμενο άρθρωμα CLR .NET (`.dll`)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Επιτυχία |
| **11. Άρθρωμα Erlang/OTP BEAM (`.beam`)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Επιτυχία |
| **12. Bytecode συμβολαίου EVM (μεταδεδομένα Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Επιτυχία |
| **13. Καταγραφή δικτύου libpcap (`.pcap`)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Επιτυχία |
| **14. Κειμενικό άρθρωμα NVIDIA PTX (`.ptx`)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Επιτυχία |
| **15. Πίνακας συμβολοσειρών αδειών JavaScript (`.js`)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Επιτυχία |
| **16. Μεταδεδομένα μοντέλου GGUF (`.gguf`)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Επιτυχία |

### Επιβάρυνση κατασκευής και εκτέλεσης (μετρημένη)

Σε ένα δοκιμαστικό έργο 21 αρθρωμάτων JS (61,142 B πηγαίου κώδικα), εναλλασσόμενο benchmark A/B (PR #344) μείωσε τον διάμεσο χρόνο κατασκευής (p50) κατά 36.3% σε `bankrupt` (2,169.73 → 1,381.48 ms) και κατά 35.9% σε `balanced` (981.79 → 628.92 ms) με δυαδικά ταυτόσημο αποτέλεσμα. Η εκκίνηση και εκτέλεση διεργασίας μετρήθηκαν σε 52.5 ms χωρίς προστασία έναντι 64.6 ms σε `balanced` (ζευγαρωμένος λόγος 1.16×) και 63.9 ms σε `bankrupt` (1.32×) — περίπου 11–12 ms μιας εφάπαξ επιβάρυνσης προοίμου ανά βραχόβια διεργασία CLI. Το μέγεθος του παραγόμενου αντικειμένου ήταν 5,000,060 B (81.8×). Το CI εκτελεί 249 αρχεία δοκιμών (1,725+ δοκιμές) σε Ubuntu (Node 22.23.4 & 24), macOS (Node 24) και Windows (Node 24). Αναπαραγωγή αριθμών κατασκευής: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### Αξιολόγηση Red-Blue πράκτορων μαύρου κουτιού και βασική γραμμή πραγματικού πράκτορα

Σε μια αξιολόγηση δύο γύρων (PR #345), τέσσερις ανεξάρτητοι πράκτορες red-team μαύρου κουτιού επιτέθηκαν σε τρεις θωρακισμένους στόχους πρώτου μέρους (Node CJS, ESM+WASM, Python). Ο 1ος γύρος ανέκτησε όλα τα μυστικά και αφαίρεσε 97.6%–99.98% της θωράκισης· μετά τις διορθώσεις, ο 2ος γύρος (με νέα seeds) μπλόκαρε:

- Κλείδωμα χαμηλού byte του seed / αναστροφές υψηλών bit (8..31) σε JS: 0/24 ανακτήσεις μυστικού κλειδιού (άκυρα δεδομένα ή ψευδείς URL).
- Σημαίες εντοπισμού σφαλμάτων / προφόρτωσης (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): fail-closed (έξοδος 1).
- Εξωτερικά Proxy hooks του `fs` σε wrapper ESM: ανιχνεύονται μέσω του εγγενούς `util.types.isProxy`.
- Αναζήτηση μυστικών σε απλό κείμενο στην Python και αφαίρεση αυτοσφραγίδας/προθέρμανσης: κανένα μυστικό σε απλό κείμενο· η διαγραφή ή η αντικατάσταση με stub της αυτοσφραγίδας/προθέρμανσης οδηγεί σε fail-closed αποκλεισμό.
- Αφαίρεση προσαρμοσμένων ενοτήτων WASM με πρόθεμα `bla.*`/`enclave.*`: συνηθισμένα ονόματα ενοτήτων που προκύπτουν από το seed· η αφαίρεση ενοτήτων ενεργοποιεί τον κατακερματισμό (hash) του sidecar.
- Αφελής παραποίηση μεμονωμένου ή γειτονικού αρχείου: fail-closed αποκλεισμός λόγω ασυμφωνίας κατακερματισμού SHA-256.

Όριο «λευκού κουτιού»: ένας συστηματικός επιτιθέμενος που διπλώνει πλήρως σε σταθερές το άθικτο seed χρόνου εκτέλεσης, επανυπολογίζει μη υπογεγραμμένες ενσωματωμένες σφραγίδες SHA-256 ή παγιδεύει τη `Module.prototype._compile` στη μνήμη (`node -e`) μπορεί ακόμα να αφαιρέσει το επίπεδο πελάτη (~99% των ενσωματωμένων byte). Κρατάτε τα πραγματικά κλειδιά υπογραφής και τα κυριότερα μυστικά κλειδιά σε έναν διακομιστή. Σε μια ανεξάρτητη μελέτη shell-πράκτορα στο BLA v3.6.0 (issue #319, 3 εκτελέσεις ανά στόχο), τα διάμεσα tokens εισόδου αυξήθηκαν κατά 1.86×–3.58× στους 4 στόχους που πέρασαν την προεπιλεγμένη τιμή κατωφλίου βαθμολογίας (1.18× στο SQLite), και οι 15 θωρακισμένες ανακατασκευές πέρασαν 12/12 λειτουργικούς ελέγχους.

Πλήρεις λεπτομέρειες: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Εμπειρική έκθεση REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Συχνές Ερωτήσεις (FAQ)

<details>
<summary><strong>Ποιοι πράκτορες μπορούν να χρησιμοποιήσουν το BLA;</strong></summary>

Οποιοσδήποτε πράκτορας που υποστηρίζει τοπικούς διακομιστές MCP ή ροές εργασίας `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code και GitHub Copilot CLI). Εκτελέστε `npx bla-agents setup`.

</details>

<details>
<summary><strong>Επιβραδύνει το BLA την εφαρμογή μου ή αλλάζει το αποτέλεσμα εκτέλεσής της;</strong></summary>

Όχι, οι κρίσιμοι βρόχοι της επιχειρηματικής λογικής δεν επηρεάζονται: οι καταστροφείς προϋπολογισμού βρίσκονται πίσω από αδιαφανείς κατηγορηματικές συναρτήσεις $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) και αδρανή μεταδεδομένα, και οι 16 στόχοι του benchmark διατηρούν 100% ισοδυναμία εισόδου/εξόδου. Οι βραχόβιες διεργασίες CLI καταβάλλουν μόνο ένα εφάπαξ κόστος εκκίνησης/ανάλυσης του προοίμου (μετρημένος ζευγαρωμένος λόγος εκκίνησης διεργασίας 1.16×–1.32× σε δοκιμαστικό έργο 21 αρθρωμάτων JS).

</details>

<details>
<summary><strong>Πρέπει να έχω εγκατεστημένα τα Hopper, Ghidra, IDA ή WABT;</strong></summary>

Όχι. Και οι 26 θωρακίσεις μορφών είναι ενσωματωμένες απευθείας στο `bla-agents` χωρίς καμία εξωτερική εξάρτηση.

</details>

<details>
<summary><strong>Ανεβάζει το BLA τον πηγαίο κώδικά μου ή τα δυαδικά μου αρχεία κάπου;</strong></summary>

Ποτέ. Όλες οι λειτουργίες εκτελούνται 100% τοπικά στον υπολογιστή σας.

</details>

<a id="documentation"></a>

## Τεκμηρίωση

- [Εγκατάσταση και ρύθμιση πράκτορα](../installation.md)
- [Κατάλογος CLI και 31 εργαλείων MCP](../cli-and-mcp.md)
- [Τεχνικός πίνακας άμυνας Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Εμπειρική έκθεση REA και αξιολόγησης Red-Blue](../redteam/empirical-rea-validation.md)
- [Αποποίηση ευθύνης](../../DISCLAIMER.md) · [Άδεια MIT](../../LICENSE)

## Ιστορικό αστεριών

Το [Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) σχεδιάζει την αύξηση αστεριών GitHub για το [`qybaihe/bla`](https://github.com/qybaihe/bla). Η εικόνα μένει σε cache περίπου μία ημέρα και δεν είναι μέτρηση ανά δευτερόλεπτο. Επιλέξτε την για το πλήρες ιστορικό.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Γράφημα ιστορικού αστεριών του αποθετηρίου qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
