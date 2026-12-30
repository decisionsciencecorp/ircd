# Client protocol acceptance matrix

Scorecard for dsc-ircd **0.1.0**. The human manual is [protocol.md](protocol.md). This file says, for each surface, whether the server implements it and which test defends the claim.

**Bar:** modern client IRC plus every IRCv3 capability the server advertises. A capability in `CAP LS` without a test is a failure, not a roadmap item.

| Status | Meaning |
|--------|---------|
| **PASS** | Implemented. An in-tree end-to-end test (and a curated irctest probe, where one is listed) defends it. |
| **PARTIAL** | Present, and short of the contract we would be willing to advertise. |
| **MISSING** | Required for the claim, and not implemented. Unknown commands are `421`. |
| **NON-GOAL** | Out of this program on purpose. |

irctest's curated gate and its allowlist: [IRCTEST.md](IRCTEST.md). How to run the suite: [TESTING.md](TESTING.md).

Internal phase names (`F1`, `A6`, task numbers) in the tables below are the original landing trail. They are not part of the wire protocol.

## Non-goals

| Surface | Why out |
|---------|---------|
| Server-to-server linking / multi-node history | Network topology; separate epic if needed |
| In-daemon NickServ / ChanServ | Atheme/Anope **beside** dsc-ircd ([#2160](https://tasks.decisionsciencecorp.com/admin/view.php?id=2160)) |
| Unreal module ecosystem parity | Ops reference only; not a GPL port checklist |
| Choosing a public hostname and opening the port | Deployment. The protocol does not change. See [security.md](security.md). |
| Ban/invite **exceptions** (`+e` / `+I`) | Optional; not claimed in `optional_behaviors` / IRCTEST allowlist |
| Caps we do **not** advertise (`multi-prefix`, `account-notify`, `extended-join`, `labeled-response`, `setname`, `MONITOR`, STS, …) | NAK on REQ is correct until we implement + advertise |
| Full WHOX field set | **Not advertised** — classic WHO 352 only (F1c honesty) |

---

## A. Registration, CAP, liveness

| Surface | Status | Tip notes | Phase | In-tree / irctest |
|---------|--------|-----------|-------|-------------------|
| NICK + USER → 001–004 | PASS | Registration path | — | `protocol_*_e2e` |
| 005 ISUPPORT | PASS | CASEMAPPING, CHANTYPES, PREFIX, NICKLEN, CHANNELLEN, CHANMODES=b,,,nti, NETWORK, UTF8*, CLIENTTAGDENY, TARGMAX; `CHATHISTORY` + `MSGREFTYPES` when history on; **no WHOX** | — | register / C7 / F slices |
| 005 `MSGREFTYPES` | PASS | `msgid,timestamp` when history enabled | F3 | `protocol_c7_e2e` / `protocol_f_slices_e2e` |
| CAP LS/LIST/REQ/END + atomic NAK | PASS | Mixed unknown → full NAK | — | `protocol_c3_e2e`, irctest CAP probes |
| `cap-notify` | PASS | Always on; cannot disable | — | CAP e2e |
| PING / PONG | PASS | Bare PING → 409 | — | curated `testPing*` |
| QUIT + ERROR Closing Link | PASS | Reason preserved | — | curated `testQuit*` |
| 421 unknown command | PASS | | — | routes e2e |
| 461 need more params (core verbs) | PASS | Core + F1d verbs | F1d | `protocol_f_slices_e2e` |
| PASS (server password) | PASS | Optional `server.password`; 464 when wrong; no-op when unset | F1d | session |
| Flood / line limits / disconnect cleanup | PASS | Gate A | — | `gate_a_acceptance_e2e` |

---

## B. Messaging & channels

| Surface | Status | Tip notes | Phase | Evidence |
|---------|--------|-----------|-------|----------|
| Channel PRIVMSG | PASS | Membership / `+n` checks | — | curated Privmsg / JOIN |
| Direct user PRIVMSG | PASS | | — | curated `testPrivmsgToUser` |
| NOTICE (channel + user) | PASS | No error replies (correct) | — | protocol e2e |
| TAGMSG | PASS | Requires `message-tags`; C7 | — | `protocol_c7_e2e` |
| Client-only `+` tag relay | PASS | Unescape + escape once on relay (F2a; double-escape fixed in #9020) | F2a | `protocol_c7_e2e`, `event_log_e2e` |
| JOIN / PART / NICK fanout | PASS | ClientId identity; ascii casemap | — | Gate A / curated |
| TOPIC | PASS | `+t` op check | — | protocol e2e |
| KICK | PASS | Authoritative membership | — | protocol e2e |
| MODE `+o` / `+n` / `+t` | PASS | Multi-arg `+oo` (C8) | — | `protocol_c8_e2e` |
| MODE `+i` + INVITE list | PASS | Invite-only JOIN + invite consume; INVITE 403/442/482/401/443/341 | — | `protocol_c2_e2e` / `protocol_f1b_e2e` |
| MODE `+b` bans | PASS | Add/remove/list (367/368) + JOIN 474; simple masks; no `+e`/`+I` (NON-GOAL) | — | `protocol_c2_e2e` |
| User modes | PARTIAL | Silent ignore for non-oper umodes (oper path separate) | F4 | — |
| Standalone NAMES | PASS | Wire-split to `max_line_bytes`; TARGMAX=NAMES:1 | F1c | curated JoinNamreply / F slices |
| LIST | PASS | Basic channel filter | F1c | `protocol_f_slices_e2e` |
| WHO | PASS | Channel/mask; `H`/`G` (+ `@` for ops); username from USER; **WHOX not advertised** | F1c | F slices |
| WHOIS | PASS | 311/301/312/313/330/319/318 | F1c | F slices |
| INVITE verb | PASS | 341 + delivery; 403/442/482/401/443; invite-notify unadvertised (ok) | — | `protocol_f1b_e2e` |
| AWAY | PASS | Set/clear → 306/305; WHOIS/PRIVMSG 301; WHO `G`/`H` | — | `protocol_f1a_e2e` |
| USERHOST / ISON / TIME / INFO | PASS | 302 / 303 / 391 / 371+374 | F1d | `protocol_f_slices_e2e` |

---

## C. Advertised IRCv3 capabilities

| Cap | Advertised? | Status | Tip notes | Phase |
|-----|-------------|--------|-----------|-------|
| `cap-notify` | always | PASS | | — |
| `message-tags` | always | PASS | TAGMSG + `+` relay; escape; tag-block size → **417** | F2a |
| `server-time` | always | PASS | Timestamp adapt on bus lines | F2a / F2b |
| `account-tag` | always | PASS | On authed PRIVMSG/NOTICE/TAGMSG fanout; WHOIS 330 | F2b |
| `batch` | always | PASS | CHATHISTORY framing + `@batch=` with CRLF-correct BATCH ± | F2b / F3 |
| `sasl=PLAIN` | when accounts | PASS | Chunked AUTHENTICATE; 905/906/907; TLS-only when required | F2c |
| `draft/chathistory` | when history store live | PASS | CAP suppresses JOIN auto-replay when negotiated; verb itself is gated by live store + ISUPPORT `CHATHISTORY=` (see §D) | F3 |
| `away-notify` | always | PASS | Shared-channel notify on set/clear/join; not to self | — |
| `echo-message` | always | PASS | Sender gets its own accepted PRIVMSG / NOTICE / TAGMSG (channel and nick, including an offline org account) through its outbox, with the recipients' msgid / time / account / client tags; a message to oneself arrives once; no copy without the cap | `org_mode_e2e` |
| `draft/channel-rename` | org mode only | PASS | `RENAME` by a channel op keeps members, ops, invites, bans, modes, topic, accounts, and history (same msgids); capable members get `RENAME`, others own `PART` + `JOIN` burst (not logged); `FAIL RENAME CANNOT_RENAME` / `CHANNEL_NAME_IN_USE`; old names reserved: `FAIL JOIN CHANNEL_RENAMED`, `470` + join without the cap, `403` to who may not see it | `rename_e2e`, `org.rs` / `state.rs` / `history.rs` / `session::rename` unit tests |
| `draft/multiline=max-bytes=16384,max-lines=200` | org mode only | PASS | Client batches (PRIVMSG or NOTICE, concat, blank lines, spaces kept); `FAIL BATCH MULTILINE_*`; capable recipients get one uninterrupted batch, others the lines without blanks; one msgid / history row / event record; nested replay; batch charged as one flood line | `multiline_e2e`, `session::multiline` unit tests |

Do **not** advertise a new cap in the same commit that leaves behavior incomplete.

---

## D. CHATHISTORY (command + ISUPPORT)

| Item | Status | Phase |
|------|--------|-------|
| CAP `draft/chathistory` | PASS | F3 |
| `005 CHATHISTORY=<n>` | PASS (when history on; max 200) | — |
| `005 MSGREFTYPES` | PASS (`msgid,timestamp`) | F3 |
| Subcommand LATEST | PASS | — |
| BEFORE / AFTER / AROUND / BETWEEN / TARGETS | PASS | F3 |
| msgid / timestamp refs | PASS | F3 |
| Suppress JOIN auto-replay when negotiated | PASS | F3 |
| Batch type vocabulary | PASS (`draft/chathistory` + `@batch=`; org mode adds `draft/multiline`, nested inside `draft/chathistory` on replay) | F2b / F3 |

---

## E. Oper / moderation (client-visible)

| Surface | Status | Phase |
|---------|--------|-------|
| OPER / ADMIN | PASS (lab) | — |
| Channel op kick/topic/mode subset | PASS | — |
| KILL | PASS | Oper-only; ERROR to victim | F4 |
| WALLOPS | PASS | Oper-only fanout to opers | F4 |
| Claimed CHANMODES completeness | PASS for `b,,,nti` (no `+e`/`+I`) | — |

---

## F. Transport (client protocol adjacent)

| Surface | Status | Notes |
|---------|--------|-------|
| TCP plaintext | PASS | |
| TLS | PASS | Auth policy Gate A |
| WebSocket / WSS | PASS (daemon) | irctest WS harness still UNSUPPORTED (controller allowlist) — F5 notes |
| WS CRLF normalize | PASS | C13 |

---

## H. Org mode (`[org] enabled`, opt-in)

Off by default; with it off none of these rows change behavior. Manual: [protocol.md § Org mode](protocol.md#org-mode).

| Surface | Status | Evidence |
|---------|--------|----------|
| Registration requires SASL (`ERROR` otherwise) | PASS | `org_mode_e2e::org_mode_requires_sasl` |
| Nick = account name (`432`), case change allowed | PASS | `org_mode_binds_nick_to_account` |
| Same account reconnect replaces the older connection (one `QUIT`, `ERROR` to the old one) | PASS | `same_account_reconnect_replaces_stale_connection`, `org.rs` unit tests |
| Persistent channels: topic, `+n`/`+t`/`+i`, bans, member / operator / invited accounts in SQLite | PASS | `channels_persist_across_restart_with_ops_and_modes`, `org.rs` store tests |
| Creator account is operator; operator accounts re-opped on join; `MODE ±o` persisted | PASS | same, plus `org.rs` |
| `+i` admits member and invited accounts; INVITE of an offline account | PASS | `invite_only_admits_members_after_disconnect_and_offline_invites` |
| LIST and CHATHISTORY TARGETS hide `+i` channels from outsiders | PASS | `list_and_chathistory_targets_hide_invite_only_channels` |
| PRIVMSG / TAGMSG to an offline account (event log on) | PASS | `offline_dm_is_logged_with_target_account`, `offline_dm_needs_org_mode_and_event_log` |
| `+dsc/edit` not stored in history; author's `+dsc/delete` blanks the original row | PASS | `edit_is_relayed_and_logged_but_not_stored_in_history` |
| Author's channel `+dsc/delete` blanks the history row; `CHATHISTORY` / JOIN replay show one `[message deleted]` line with the same msgid; other deletes change nothing | PASS | `delete_history_e2e::author_delete_blanks_history_and_replays_the_placeholder`, `refused_deletes_leave_history_unchanged`, `delete_after_rename_finds_the_row`, `deleted_multiline_row_replays_as_one_placeholder_line` |
| `draft/multiline` advertised and handled in org mode only; `BATCH` stays `421` with it off | PASS | `multiline_e2e::multiline_is_advertised_and_handled_in_org_mode_only`, `org_off_cap_list_and_batch_verb_are_unchanged` |
| Multiline delivery: batch to capable clients, blank-free fallback lines, msgid / client tags on the first, one history row and one event record with the combined text | PASS | `channel_batch_reaches_capable_and_fallback_clients_once_stored_and_logged` |
| Multiline validation: `MULTILINE_MAX_BYTES` / `MAX_LINES` / `INVALID_TARGET` / `INVALID` | PASS | `invalid_batches_fail_and_deliver_nothing` |
| Multiline replay (CHATHISTORY nested batch, JOIN replay split at 350 bytes, no raw LF on the wire) | PASS | `channel_batch_…`, `join_replay_splits_long_rows_without_raw_newlines` |
| Multiline batch is one flood line; edit / offline DM / NOTICE / archived channel follow the message path; disconnect mid-batch discards it | PASS | `a_whole_batch_is_charged_as_one_line`, `edits_offline_dms_notices_and_archived_channels_use_the_message_path`, `disconnect_mid_batch_discards_it` |
| `draft/channel-rename` advertised and `RENAME` handled in org mode only; `RENAME` stays `421` with it off | PASS | `rename_e2e::org_off_rename_is_unknown_and_not_advertised`, `cap.rs` unit tests |
| `RENAME` keeps state and history, renders `RENAME` or the PART / JOIN fallback per caps, one `RENAME` event record between the channel's messages | PASS | `rename_e2e::rename_keeps_state_history_and_renders_per_caps` |
| `RENAME` errors (`461` / `403` / `442` / `482`, `CANNOT_RENAME` for invalid, archived, `#gdm-`, same name, bad reason; `CHANNEL_NAME_IN_USE` in any case); case-only rename | PASS | `rename_errors_and_case_only_rename` |
| Reserved old names: `JOIN` redirect by cap and visibility; rename back allowed; another channel cannot take one; survives restart | PASS | `join_old_name_redirects_only_who_may_see_it`, `rename_back_is_allowed_and_reserved_names_are_refused`, `rename_survives_restart` |
| KICK of an account that is offline | MISSING | KICK needs the nick online; use `+b` or remove the account |

---

## G. Curated irctest gate (F5)

**In curated `-k`:** Ping*, Privmsg*, JoinNamreply, Cap invalid/NoReq, Quit*, Part, Away* (F1a).

**Still in-tree e2e (not yet curated `-k`):** message-tags / server-time / account-tag / batch / sasl / chathistory / KILL — `protocol_f_slices_e2e` + prior protocol_* suites. Never hide via `-m not …`.

**Allowlist (intentional):** WS harness, services, STS, unadvertised caps, `+e`/`+I`, Ergo-specific — see `IRCTEST.md`.

---

## Keeping this file honest

When a row changes:

1. Update the status and the test name in the same change as the code.
2. Update [protocol.md](protocol.md) if a command, mode, numeric, or capability changed for a client author.
3. If the row is a newly advertised capability, extend the curated `-k` list in [IRCTEST.md](IRCTEST.md) once that upstream case is green. Do not paper over it with a marker exclusion.

User modes are the open **PARTIAL**. Everything else in the client tables above is **PASS** or an explicit **NON-GOAL**.
