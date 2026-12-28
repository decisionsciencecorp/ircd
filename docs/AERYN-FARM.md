# Compile farm: newdev-aeryn

Write on the coordinating machine under `/root/projects/`. Compile and test on **newdev-aeryn** (`192.168.1.179`, aarch64, 4 cores, 3.7 GiB RAM). Do not create a cargo `target/` on a disk-constrained coordinator.

This note is the Slack-org program recipe ([project 48](https://tasks.decisionsciencecorp.com/admin/doc.php?id=2144)). It is not a production deploy guide.

## Host

| Item | Value |
|------|--------|
| Host | newdev-aeryn `192.168.1.179` |
| User | `rizzn` |
| Clone | `/home/rizzn/src/ircd` |
| Toolchain | rustup stable (`rustc` / `cargo`), `cargo-tarpaulin` |
| Do not use | Crichton (scrape / Flare / BV). Coordinator cargo `target/` |

SSH from the coordinator uses the Aeryn identity key and a jump host. Passwords and key paths stay in the operator SSH config; this file does not list them.

## Copy source (no `target/`)

From the coordinator, after editing `/root/projects/ircd`:

```bash
rsync -az --delete \
  --exclude target/ \
  --exclude 'fuzz/target' \
  --exclude '.git/' \
  -e 'ssh -4 -o IdentitiesOnly=yes … jump to 192.168.1.179' \
  /root/projects/ircd/ rizzn@192.168.1.179:/home/rizzn/src/ircd/
```

`--delete` keeps the farm tree matching the coordinator source. The exclude of `.git/` is optional: keep `.git` if you want `git rev-parse` on the farm to report the same SHA. Never rsync `target/`.

If the farm clone should stay a git checkout of `decisionsciencecorp/ircd`, pull or fetch on Aeryn instead of rsync for published tips, and rsync only uncommitted work-in-progress (docs, writer patches) without `target/`.

## Tests on Aeryn

```bash
. "$HOME/.cargo/env"
cd /home/rizzn/src/ircd
cargo test -p ircd -p ircd-core --tests --lib
cargo test -p ircd --test gate_a_acceptance_e2e
cargo test -p ircd -p ircd-core --doc
cargo tarpaulin -p ircd -p ircd-core \
  --exclude-files '**/ircc/**' \
  --exclude-files '**/ircd/src/main.rs' \
  --exclude-files '**/ircd/src/ws.rs' \
  --exclude-files '**/ircd/src/tls.rs' \
  --ignore-tests --fail-under 90 --timeout 300
bash tools/c5_soak.sh
```

Coverage floor is ≥ 90% on `ircd` + `ircd-core`, same excludes as [TESTING.md](TESTING.md). Record host, SHA, coverage percent, and the named e2e commands on the slice gate card.

A first tarpaulin instrumented rebuild on this Pi takes several minutes. After that, incremental runs are faster unless tarpaulin cleans the project.

## Named e2e for IRCd slices

| Route | Command |
|-------|---------|
| Protocol pack | `cargo test -p ircd -p ircd-core --tests --lib` (includes `protocol_*_e2e`) |
| Gate A | `cargo test -p ircd --test gate_a_acceptance_e2e` |
| Soak | `bash tools/c5_soak.sh` |
| Slice 2 extra | two-client DM + TAGMSG land in the event log (card #8981) |
| Sidecar authz feed | `cargo test -p ircd --test event_log_e2e` — `target_account`, JOIN / PART / KICK records, tag values match wire (cards #9019, #9020) |
