# Thal

**Zero-cloud Android Share-Sheet brain powered by KeryDB.**

Named after the *thalamus* — the brain's sensory relay hub — **Thal** turns Android's built-in Share Sheet, clipboard, and screenshots into a private, encrypted, zero-token personal action bus in Termux.

- **0-token deterministic routing** — Classifies links (stripping tracking params like `utm_*`, `fbclid`, `si`, `igsh`), UPI/bank transactions, tasks with natural due times, code snippets, notes, and auto-expiring 10-minute OTPs without calling any cloud API.
- **Native KeryDB storage** — Full-vault encryption (`AES-256-GCM` or stdlib `HMAC-SHA256-CTR`), `multi_process=True` locking for rapid Android shares, ranked full-text search, TTL auto-expiry, and built-in relational SQL.
- **Programmable share rules (`~/.thal/rules.json`)** — Trigger clipboard OTP copy, `termux-vibrate`, `termux-notification`, custom tags, or expense logging automatically on share.
- **Offline SQL expense ledger (`thal spend`)** — Extracts amounts, currencies, merchants, and categories from shared UPI/bank SMS into a KeryDB SQL table.
- **Task reminders & morning digest (`thal due`, `thal digest`)** — Parses relative times (`tomorrow at 5:30 PM`, `in 30m`, `tonight`) and fires Android notifications with one-tap **Done** buttons.
- **Screenshot OCR + optional local LLM** — Uses local `tesseract` or a local OpenAI-compatible `llama.cpp` / **Zeux** server (`--llm`), silently falling back to 0-token rules if offline.
- **Zero-CDN offline mobile viewer (`thal ui`)** — Exports a single-file dark monochrome HTML vault viewer (works offline and inside restricted mobile viewers) or serves it live on `127.0.0.1`.

## Quickstart (Termux on Android)

```bash
git clone https://github.com/rezuca/thal.git ~/thal
cd ~/thal
sh install.sh
```

Set an encryption passphrase (or configure `passphrase_file` in `~/.thal/config.json` so non-interactive Android Share-Sheet launches pick it up automatically):

```bash
export THAL_PASSPHRASE="your-master-passphrase"
```

Now tap **Share → Termux** from any Android app (Chrome, YouTube, Instagram, SMS, Gallery).

## Commands

| Command | What it does |
| --- | --- |
| `thal share "<text or url>"` | Route and store text, URLs, or `--file <path>` (supports screenshot OCR) |
| `thal clip` | Capture and route current clipboard contents |
| `thal find <query>` | Ranked full-text search (`--kind`, `--tag`, `--json`) |
| `thal list` | List recent vault entries (`--kind`, `--tag`, `--limit`) |
| `thal get <id>` / `thal delete <id>` | Read full entry body or remove an entry |
| `thal spend [--days 7]` | Offline expense summary by currency and category (`--days 0` for all time) |
| `thal due [--notify]` | List open tasks and optionally push Termux reminder notifications |
| `thal done <id>` | Mark a task completed |
| `thal digest [--days 1] [--notify]` | Zero-token daily brief of captures, tasks, and spending |
| `thal rules [show\|init]` | Inspect or initialize `~/.thal/rules.json` |
| `thal ui --export vault.html` | Export a zero-CDN offline mobile-first HTML viewer |
| `thal ui --serve [--port 8765]` | Serve the live vault viewer on `127.0.0.1` |
| `thal stats` / `thal verify` / `thal prune` | Vault stats, cryptographic integrity check, and expired-item cleanup |
| `thal backup <dest.kdb>` / `thal export` | Hydrated KeryDB snapshot backup or portable JSON export |

## Sharing a Vault with Kerykon

Because Thal writes into the `thal` namespace by default (`--ns thal`), point `~/.thal/config.json` at your Kerykon vault so both tools share one encrypted database:

```json
{
  "db": "~/.kerykon/kerykon.kdb",
  "ns": "thal",
  "passphrase_file": "~/.thal/.pass",
  "llm_enabled": false,
  "llm_url": "http://127.0.0.1:8080",
  "llm_model": "zeux-1.7b"
}
```

Protect `~/.thal/.pass` with `chmod 600 ~/.thal/.pass`.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — built by [rezuca](https://github.com/rezuca).
