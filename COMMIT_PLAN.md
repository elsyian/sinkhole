# Commit plan

A suggested order for building this repo up in small, reviewable steps. It is a guide only: each step should leave the tests passing. Run `python -m unittest discover -s tests -v` before each commit.

Tip: on Windows, mark the installer executable once it's added: `git update-index --chmod=+x deploy/install.sh`.

1. **`chore: project skeleton`**
   - `pyproject.toml`, `LICENSE`, `.gitignore`, `.gitattributes`
   - `sinkhole/__init__.py`
   - a two-line `README.md`

2. **`feat(dns): wire-format encoder/decoder with safe parsing`**
   - `sinkhole/dnspacket.py`
   - `tests/test_dnspacket.py`, covering round trips, compression, malformed packets and the fuzz loop

3. **`feat(lists): parse hosts, plain and AdBlock lists with suffix matching`**
   - `sinkhole/blocklist.py` (parsing, `DomainSet`, `BlocklistManager`)
   - `blocklists/sample-ads.hosts`, `blocklists/sample-trackers.txt`, `blocklists/sample-adblock.txt`
   - `tests/fixtures/mixed-list.txt`, `tests/test_blocklist.py`

4. **`feat(cache): TTL-aware LRU response cache`**
   - `sinkhole/cache.py`
   - cache tests in `tests/test_cache_config_log.py`

5. **`feat(upstream): forwarding with failover, random IDs and TCP retry`**
   - `sinkhole/upstream.py`

6. **`feat(config): TOML config with validation and 3.9 fallback parser`**
   - `sinkhole/tomlcompat.py`, `sinkhole/config.py`
   - `config/sinkhole.toml`
   - config tests

7. **`feat(core): resolver engine and UDP/TCP servers`**
   - `sinkhole/policy.py` (blocklist and allowlist stages only at first)
   - `sinkhole/resolver.py`, `sinkhole/server.py`
   - `tests/helpers.py` (fake upstream), `tests/test_end_to_end.py`

8. **`feat(cli): run, check, allow/block and query commands`**
   - `sinkhole/cli.py`, `sinkhole/__main__.py`
   - `tests/test_cli.py`

9. **`feat(log): SQLite query log with batching and retention`**
   - `sinkhole/querylog.py`
   - `stats` command
   - query log tests

10. **`feat(detector): flag high-entropy, long-label and burst lookups`**
    - `sinkhole/detector.py`, `tests/test_detector.py`
    - wire alerts into the resolver
    - optional `auto_block`

11. **`feat(schedule): per-client quiet hours for domain categories`**
    - `sinkhole/schedule.py`
    - quiet-hours stage in `policy.py`
    - `blocklists/category-social.txt`
    - `tests/test_policy.py`

12. **`feat(dashboard): single-page dashboard and JSON API`**
    - `sinkhole/dashboard.py`
    - dashboard end-to-end test

13. **`feat(lists): sinkhole update downloads remote lists`**
    - `update_lists()` in `blocklist.py`
    - `update` command
    - live reload of changed list files

14. **`build(deploy): Raspberry Pi installer and hardened systemd unit`**
    - `deploy/install.sh`, `deploy/sinkhole.service`

15. **`ci: test on Python 3.9 and 3.12`, `docs: full README`**
    - `.github/workflows/ci.yml`
    - `README.md`
    - this file
