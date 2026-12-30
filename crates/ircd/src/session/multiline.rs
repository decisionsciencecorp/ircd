//! IRCv3 `draft/multiline` in org mode: client batch collection, the bus
//! payload, per-recipient rendering, and history replay of multi-line rows.
//! Wire contract: docs/protocol.md § Multiline messages.
//!
//! A finished batch becomes one synthetic `PRIVMSG` / `NOTICE` whose text is
//! the combined value (lines joined by `\n`), so the normal message path
//! applies permissions, history, the event log, and echo. Fanout carries the
//! whole rendered batch as **one** outbox entry: nothing can interleave with
//! it, and a full queue drops it whole. Each recipient session then renders
//! that entry for its own caps ([`adapt`]).

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

use ircd_core::tags::{
    adapt_bus_line, prepend_tag, prepend_tag_block, split_tags, tag_server_time, unix_ms_to_rfc3339,
};
use ircd_core::{ascii_casefold, field_has_control, RawLine};

use super::cap::has_cap;
use crate::history::HistMsg;

/// Capability and batch type name.
pub(crate) const CAP: &str = "draft/multiline";
/// `max-bytes`: combined value, including each joining `\n`.
pub(crate) const MAX_BYTES: usize = 16384;
/// `max-lines`: `PRIVMSG` / `NOTICE` lines in one batch, concat lines included.
pub(crate) const MAX_LINES: usize = 200;
/// Tag joining a line to the previous one with no separator.
pub(crate) const CONCAT_TAG: &str = "draft/multiline-concat";
/// Replay splits stored segments longer than this (bytes, at UTF-8 and
/// preferably word boundaries) so every replayed line fits 512 bytes with the
/// worst-case prefix and target the spec allows for.
pub(crate) const REPLAY_CHUNK_BYTES: usize = 350;

/// `CAP LS` token for org mode.
pub(crate) fn cap_token() -> String {
    format!("{CAP}=max-bytes={MAX_BYTES},max-lines={MAX_LINES}")
}

/// Sends and receives multiline batches: needs both `draft/multiline` and
/// `batch` (the spec makes `batch` a dependency).
pub(super) fn capable(caps: &HashSet<String>) -> bool {
    has_cap(caps, CAP) && has_cap(caps, "batch")
}

static NEXT_REF: AtomicU64 = AtomicU64::new(1);

/// Server batch reference. Unique per process; a batch is always written in
/// one piece, so it never overlaps another batch with the same reference.
fn next_ref() -> String {
    format!("ml{}", NEXT_REF.fetch_add(1, Ordering::Relaxed))
}

/// One component line of a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Part {
    pub text: String,
    /// Joined to the previous line with no `\n`.
    pub concat: bool,
}

/// The combined message value: lines joined by `\n`, except concat lines.
pub(super) fn combine(parts: &[Part]) -> String {
    let mut out = String::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 && !p.concat {
            out.push('\n');
        }
        out.push_str(&p.text);
    }
    out
}

/// A `FAIL BATCH` standard reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Fail {
    MaxBytes,
    MaxLines,
    InvalidTarget { batch: String, provided: String },
    Invalid(&'static str),
}

const INVALID: &str = "Invalid multiline batch";

impl Fail {
    pub(super) fn line(&self, server: &str) -> String {
        match self {
            Fail::MaxBytes => format!(
                ":{server} FAIL BATCH MULTILINE_MAX_BYTES {MAX_BYTES} :Multiline batch max-bytes exceeded\r\n"
            ),
            Fail::MaxLines => format!(
                ":{server} FAIL BATCH MULTILINE_MAX_LINES {MAX_LINES} :Multiline batch max-lines exceeded\r\n"
            ),
            Fail::InvalidTarget { batch, provided } => format!(
                ":{server} FAIL BATCH MULTILINE_INVALID_TARGET {batch} {provided} :Invalid multiline target\r\n"
            ),
            Fail::Invalid(why) => format!(":{server} FAIL BATCH MULTILINE_INVALID :{why}\r\n"),
        }
    }
}

/// A batch being collected.
#[derive(Debug)]
struct Batch {
    target: String,
    /// Tag block of the opening `BATCH` (client-only tags ride here).
    tags: Option<String>,
    command: Option<&'static str>,
    parts: Vec<Part>,
    bytes: usize,
}

impl Batch {
    fn new(target: String, tags: Option<String>) -> Self {
        Self {
            target,
            tags,
            command: None,
            parts: Vec::new(),
            bytes: 0,
        }
    }

    fn push(&mut self, msg: &RawLine) -> Result<(), Fail> {
        let command = if msg.command_eq("PRIVMSG") {
            "PRIVMSG"
        } else if msg.command_eq("NOTICE") {
            "NOTICE"
        } else {
            return Err(Fail::Invalid(INVALID));
        };
        if self.command.is_some_and(|c| c != command) {
            return Err(Fail::Invalid(INVALID));
        }
        let Some(concat) = inner_concat(msg.tags.as_deref()) else {
            return Err(Fail::Invalid(
                "Only batch and draft/multiline-concat tags are allowed inside a multiline batch",
            ));
        };
        let (Some(target), Some(text)) = (msg.params.first(), msg.params.get(1)) else {
            return Err(Fail::Invalid(INVALID));
        };
        if target.is_empty() {
            return Err(Fail::Invalid(INVALID));
        }
        if ascii_casefold(target) != ascii_casefold(&self.target) {
            return Err(Fail::InvalidTarget {
                batch: self.target.clone(),
                provided: target.clone(),
            });
        }
        if field_has_control(text) {
            return Err(Fail::Invalid(
                "Invalid multiline batch with control characters",
            ));
        }
        if concat && text.is_empty() {
            return Err(Fail::Invalid(
                "Invalid multiline batch with concatenated blank line",
            ));
        }
        if self.parts.len() >= MAX_LINES {
            return Err(Fail::MaxLines);
        }
        let sep = usize::from(!self.parts.is_empty() && !concat);
        let bytes = self.bytes + sep + text.len();
        if bytes > MAX_BYTES {
            return Err(Fail::MaxBytes);
        }
        self.bytes = bytes;
        self.command = Some(command);
        self.parts.push(Part {
            text: text.clone(),
            concat,
        });
        Ok(())
    }

    fn finish(self) -> Result<Ready, Fail> {
        let Some(command) = self.command else {
            return Err(Fail::Invalid("Invalid multiline batch with no lines"));
        };
        if self.parts.iter().all(|p| p.text.is_empty()) {
            return Err(Fail::Invalid(
                "Invalid multiline batch with blank lines only",
            ));
        }
        let text = combine(&self.parts);
        Ok(Ready {
            command,
            target: self.target,
            tags: self.tags,
            parts: self.parts,
            text,
            reference: next_ref(),
        })
    }
}

/// `Some(concat)` when the inner line carries only `batch` and the concat
/// tag; `None` for any other tag (the spec puts client tags on the opening
/// `BATCH`).
fn inner_concat(tags: Option<&str>) -> Option<bool> {
    let mut concat = false;
    for part in tags.unwrap_or("").split(';').filter(|p| !p.is_empty()) {
        match part.split_once('=').map(|(k, _)| k).unwrap_or(part) {
            "batch" => {}
            CONCAT_TAG => concat = true,
            _ => return None,
        }
    }
    Some(concat)
}

/// Value of the `batch` tag in an inbound tag block.
fn batch_tag(tags: Option<&str>) -> Option<&str> {
    tags?.split(';').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k == "batch").then_some(v)
    })
}

fn is_message(msg: &RawLine) -> bool {
    msg.command_eq("PRIVMSG") || msg.command_eq("NOTICE") || msg.command_eq("TAGMSG")
}

#[derive(Debug)]
struct Open {
    reference: String,
    /// `None` once the batch failed: its remaining lines are dropped quietly.
    batch: Option<Batch>,
}

/// A valid, closed batch ready for the message path.
#[derive(Debug)]
pub(super) struct Ready {
    pub command: &'static str,
    pub target: String,
    pub tags: Option<String>,
    pub parts: Vec<Part>,
    /// Combined value.
    pub text: String,
    reference: String,
}

impl Ready {
    /// The message the normal `PRIVMSG` / `NOTICE` arm handles: opening
    /// `BATCH` tags, batch target, combined text.
    pub(super) fn to_msg(&self) -> RawLine {
        RawLine {
            tags: self.tags.clone(),
            prefix: None,
            command: self.command.to_string(),
            params: vec![self.target.clone(), self.text.clone()],
        }
    }

    fn head(&self, prefix: &str) -> String {
        head_line(prefix, &self.reference, &self.target)
    }

    fn body(&self, prefix: &str) -> String {
        body(
            prefix,
            &self.reference,
            self.command,
            &self.target,
            &self.parts,
        )
    }
}

/// Per-connection state: at most one open batch.
#[derive(Debug, Default)]
pub(super) struct Batches {
    open: Option<Open>,
}

/// What the session does with an inbound line.
#[derive(Debug)]
pub(super) enum Step {
    /// Not part of a batch: handle as usual.
    Pass(RawLine),
    /// Taken by the batch (or dropped); nothing to send.
    Consumed,
    /// Send this `FAIL`.
    Fail(Fail),
    /// The batch closed and is valid.
    Ready(Ready),
}

impl Batches {
    /// Whether `msg` is a line (or the close) of the batch being collected.
    /// Such lines are not charged to flood control; the opening `BATCH` is.
    pub(super) fn is_free(&self, msg: &RawLine) -> bool {
        let Some(open) = self.open.as_ref().filter(|o| o.batch.is_some()) else {
            return false;
        };
        if msg.command_eq("BATCH") {
            return msg.params.first().and_then(|p| p.strip_prefix('-'))
                == Some(open.reference.as_str());
        }
        batch_tag(msg.tags.as_deref()) == Some(open.reference.as_str())
    }

    /// A line of the open batch was refused before parsing its tags (`417`):
    /// the batch cannot be completed as sent.
    pub(super) fn poison(&mut self, msg: &RawLine) -> Option<Fail> {
        if !self.is_free(msg) {
            return None;
        }
        if msg.command_eq("BATCH") {
            self.open = None;
        } else if let Some(open) = self.open.as_mut() {
            open.batch = None;
        }
        Some(Fail::Invalid(INVALID))
    }

    pub(super) fn intercept(&mut self, msg: RawLine, caps: &HashSet<String>) -> Step {
        if msg.command_eq("BATCH") {
            return self.on_batch(&msg, caps);
        }
        let Some(reference) = batch_tag(msg.tags.as_deref()).map(str::to_string) else {
            return Step::Pass(msg);
        };
        let ours = self.open.as_ref().is_some_and(|o| o.reference == reference);
        if !ours {
            // A message of a batch that was refused or never opened is not
            // delivered on its own.
            return if is_message(&msg) {
                Step::Consumed
            } else {
                Step::Pass(msg)
            };
        }
        let Some(open) = self.open.as_mut() else {
            return Step::Consumed;
        };
        let Some(batch) = open.batch.as_mut() else {
            return Step::Consumed;
        };
        match batch.push(&msg) {
            Ok(()) => Step::Consumed,
            Err(fail) => {
                open.batch = None;
                Step::Fail(fail)
            }
        }
    }

    fn on_batch(&mut self, msg: &RawLine, caps: &HashSet<String>) -> Step {
        let Some(first) = msg.params.first() else {
            return Step::Fail(Fail::Invalid("BATCH needs a reference tag"));
        };
        if let Some(reference) = first.strip_prefix('-') {
            let ours = self.open.as_ref().is_some_and(|o| o.reference == reference);
            if !ours {
                return Step::Consumed;
            }
            return match self.open.take().and_then(|o| o.batch) {
                Some(batch) => match batch.finish() {
                    Ok(ready) => Step::Ready(ready),
                    Err(fail) => Step::Fail(fail),
                },
                None => Step::Consumed,
            };
        }
        let Some(reference) = first.strip_prefix('+').filter(|r| !r.is_empty()) else {
            return Step::Fail(Fail::Invalid("BATCH needs a reference tag"));
        };
        if !capable(caps) {
            return Step::Fail(Fail::Invalid(
                "Negotiate batch and draft/multiline before sending a multiline batch",
            ));
        }
        if msg.params.get(1).map(String::as_str) != Some(CAP) {
            return Step::Fail(Fail::Invalid("Unsupported batch type"));
        }
        let Some(target) = msg.params.get(2).filter(|t| !t.is_empty()) else {
            return Step::Fail(Fail::Invalid("Multiline batch needs a target"));
        };
        if self.open.is_some() {
            return Step::Fail(Fail::Invalid("Another multiline batch is already open"));
        }
        self.open = Some(Open {
            reference: reference.to_string(),
            batch: Some(Batch::new(target.clone(), msg.tags.clone())),
        });
        Step::Consumed
    }
}

fn head_line(prefix: &str, reference: &str, target: &str) -> String {
    format!(":{prefix} BATCH +{reference} {CAP} {target}\r\n")
}

fn body(prefix: &str, reference: &str, command: &str, target: &str, parts: &[Part]) -> String {
    let mut out = String::new();
    for p in parts {
        let concat = if p.concat {
            ";draft/multiline-concat"
        } else {
            ""
        };
        out.push_str(&format!(
            "@batch={reference}{concat} :{prefix} {command} {target} :{}\r\n",
            p.text
        ));
    }
    out.push_str(&format!(":{prefix} BATCH -{reference}\r\n"));
    out
}

/// First line the message arms build: the opening `BATCH` for a multiline
/// message, the usual single line otherwise. Tags (msgid, time, account,
/// client tags) are prepended to it as to any message line.
pub(super) fn opening(
    ml: Option<&Ready>,
    prefix: &str,
    command: &str,
    target: &str,
    text: &str,
) -> String {
    match ml {
        Some(r) => r.head(prefix),
        None => format!(":{prefix} {command} {target} :{text}\r\n"),
    }
}

/// [`opening`] for a channel message just stored in history: carries the
/// row's `msgid` and `time`.
pub(super) fn stored_opening(ml: Option<&Ready>, h: &HistMsg) -> String {
    match ml {
        Some(r) => {
            let head = r.head(&h.prefix);
            let timed = prepend_tag(&head, "time", &unix_ms_to_rfc3339(h.ts_ms));
            prepend_tag(&timed, "msgid", &h.msgid())
        }
        None => h.tagged_privmsg(),
    }
}

/// Append the component lines and the close to a tagged opening line. The
/// opening always carries `time`, so fallback lines share one timestamp.
/// Single-line messages pass through unchanged.
pub(super) fn close(ml: Option<&Ready>, line: String, prefix: &str) -> String {
    match ml {
        Some(r) => {
            let mut out = tag_server_time(&line);
            out.push_str(&r.body(prefix));
            out
        }
        None => line,
    }
}

/// Whether an outbox entry is a multiline batch built by [`close`].
pub(super) fn is_payload(entry: &str) -> bool {
    let Some((first, rest)) = entry.split_once("\r\n") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let (_, body) = split_tags(first);
    let mut words = body.split(' ');
    words.next().is_some_and(|p| p.starts_with(':'))
        && words.next() == Some("BATCH")
        && words.next().is_some_and(|r| r.starts_with('+'))
        && words.next() == Some(CAP)
}

/// Render a batch payload for one recipient.
///
/// - With `draft/multiline` and `batch`: the batch as built; the opening
///   line's tags are filtered by the recipient's caps like any line.
/// - Otherwise: the component lines without blanks. The first carries every
///   tag of the opening line (msgid, time, account, client tags); later lines
///   carry only `time` and `account`.
///
/// `outer` nests the result in an enclosing batch (`CHATHISTORY`).
pub(super) fn adapt(payload: &str, caps: &HashSet<String>, outer: Option<&str>) -> String {
    let mut lines = payload.split("\r\n").filter(|l| !l.is_empty());
    let Some(head) = lines.next() else {
        return String::new();
    };
    let rest: Vec<&str> = lines.collect();
    let (close, inner): (&str, &[&str]) = match rest.split_last() {
        Some((c, i)) => (*c, i),
        None => ("", &[]),
    };
    let mut out = String::new();
    if capable(caps) {
        out.push_str(&with_outer(adapt_bus_line(head, caps), outer));
        for l in inner {
            out.push_str(l);
            out.push_str("\r\n");
        }
        out.push_str(close);
        out.push_str("\r\n");
        return out;
    }
    let head_tags = split_tags(head).0.unwrap_or("");
    let later_tags = head_tags
        .split(';')
        .filter(|p| p.starts_with("time=") || p.starts_with("account="))
        .collect::<Vec<_>>()
        .join(";");
    let mut first = true;
    for l in inner {
        let Some(m) = RawLine::parse(l) else {
            continue;
        };
        let (Some(prefix), Some(target), Some(text)) =
            (m.prefix.as_deref(), m.params.first(), m.params.get(1))
        else {
            continue;
        };
        if text.is_empty() {
            continue;
        }
        let tags = if first {
            head_tags
        } else {
            later_tags.as_str()
        };
        first = false;
        let bare = format!(":{prefix} {} {target} :{text}\r\n", m.command);
        let line = adapt_bus_line(&prepend_tag_block(&bare, tags), caps);
        out.push_str(&with_outer(line, outer));
    }
    out
}

fn with_outer(line: String, outer: Option<&str>) -> String {
    match outer {
        Some(b) => prepend_tag(&line, "batch", b),
        None => line,
    }
}

/// Split stored text into component lines: one per `\n` segment, and, when
/// `limit` is set, segments longer than it into concat chunks.
pub(super) fn split_text(text: &str, limit: Option<usize>) -> Vec<Part> {
    let mut parts = Vec::new();
    for segment in text.split('\n') {
        let mut rest = segment;
        let mut concat = false;
        loop {
            let cut = match limit {
                Some(limit) if rest.len() > limit => split_point(rest, limit),
                _ => rest.len(),
            };
            parts.push(Part {
                text: rest[..cut].to_string(),
                concat,
            });
            rest = &rest[cut..];
            if rest.is_empty() {
                break;
            }
            concat = true;
        }
    }
    parts
}

/// Byte index to cut `s` (longer than `limit`) at: never inside a UTF-8
/// sequence, after the last space in the window when that keeps at least
/// half of it (the space stays at the end of the first piece), and always
/// past index 0.
fn split_point(s: &str, limit: usize) -> usize {
    let mut end = limit.max(1);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 {
        // First character is wider than the limit: take it whole.
        return s.chars().next().map_or(s.len(), char::len_utf8);
    }
    match s[..end].rfind(' ') {
        Some(sp) if sp + 1 >= end / 2 => sp + 1,
        _ => end,
    }
}

/// One stored history row for `CHATHISTORY` / JOIN replay.
///
/// A row without `\n` (and, in org mode, no longer than
/// [`REPLAY_CHUNK_BYTES`]) is the single tagged line it always was. Other
/// rows are rendered as a multiline batch ([`adapt`]): a nested
/// `draft/multiline` batch for capable clients, split lines otherwise. A raw
/// `\n` never reaches the wire inside a line.
///
/// A deleted row is always one `PRIVMSG` carrying
/// [`crate::history::DELETED_PLACEHOLDER`], with its msgid and time: never
/// split, never a multiline batch, and never skipped for its empty text.
pub(super) fn replay(
    h: &HistMsg,
    caps: &HashSet<String>,
    outer: Option<&str>,
    org_on: bool,
) -> String {
    if h.deleted {
        return with_outer(adapt_bus_line(&h.tagged_privmsg(), caps), outer);
    }
    let long = org_on && h.text.len() > REPLAY_CHUNK_BYTES;
    if !h.text.contains('\n') && !long {
        return with_outer(adapt_bus_line(&h.tagged_privmsg(), caps), outer);
    }
    let parts = split_text(&h.text, org_on.then_some(REPLAY_CHUNK_BYTES));
    let reference = next_ref();
    let mut payload = format!(
        "@msgid={};time={} {}",
        h.msgid(),
        unix_ms_to_rfc3339(h.ts_ms),
        head_line(&h.prefix, &reference, &h.channel)
    );
    payload.push_str(&body(&h.prefix, &reference, "PRIVMSG", &h.channel, &parts));
    adapt(&payload, caps, outer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(list: &[&str]) -> HashSet<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    fn full() -> HashSet<String> {
        caps(&["batch", CAP, "message-tags", "server-time", "account-tag"])
    }

    fn line(s: &str) -> RawLine {
        RawLine::parse(s).unwrap()
    }

    fn feed(b: &mut Batches, lines: &[&str], caps: &HashSet<String>) -> Vec<Step> {
        lines.iter().map(|l| b.intercept(line(l), caps)).collect()
    }

    fn ready(steps: Vec<Step>) -> Ready {
        match steps.into_iter().last() {
            Some(Step::Ready(r)) => r,
            other => panic!("not ready: {other:?}"),
        }
    }

    fn fail_of(step: &Step) -> &Fail {
        match step {
            Step::Fail(f) => f,
            other => panic!("not a FAIL: {other:?}"),
        }
    }

    #[test]
    fn cap_token_and_capability() {
        assert_eq!(cap_token(), "draft/multiline=max-bytes=16384,max-lines=200");
        assert!(capable(&caps(&["batch", "DRAFT/MULTILINE"])));
        assert!(!capable(&caps(&[CAP])), "batch is required");
        assert!(!capable(&caps(&["batch"])));
    }

    #[test]
    fn spec_example_combines_and_keeps_spaces() {
        let mut b = Batches::default();
        let r = ready(feed(
            &mut b,
            &[
                "@+note=x BATCH +123 draft/multiline #channel",
                "@batch=123 PRIVMSG #channel hello",
                "@batch=123 PRIVMSG #channel :",
                "@batch=123 privmsg #CHANNEL :  how is ",
                "@batch=123;draft/multiline-concat PRIVMSG #channel :everyone? ",
                "BATCH -123",
            ],
            &full(),
        ));
        assert_eq!(r.command, "PRIVMSG");
        assert_eq!(r.target, "#channel");
        assert_eq!(r.text, "hello\n\n  how is everyone? ");
        assert_eq!(r.tags.as_deref(), Some("+note=x"));
        let msg = r.to_msg();
        assert!(msg.command_eq("PRIVMSG"));
        assert_eq!(msg.params, vec!["#channel".to_string(), r.text.clone()]);
        assert_eq!(msg.tags.as_deref(), Some("+note=x"));
        assert!(b.open.is_none());
    }

    #[test]
    fn non_batch_lines_pass_and_interleave() {
        let mut b = Batches::default();
        let c = full();
        assert!(matches!(
            b.intercept(line("PRIVMSG #c :plain"), &c),
            Step::Pass(_)
        ));
        assert!(matches!(
            b.intercept(line("BATCH +a draft/multiline #c"), &c),
            Step::Consumed
        ));
        // PING and an untagged PRIVMSG still run while the batch is open.
        assert!(matches!(b.intercept(line("PING :x"), &c), Step::Pass(_)));
        assert!(matches!(
            b.intercept(line("PRIVMSG #c :between"), &c),
            Step::Pass(_)
        ));
        // A non-message with a foreign batch tag passes; a message is dropped.
        assert!(matches!(
            b.intercept(line("@batch=zz PING :y"), &c),
            Step::Pass(_)
        ));
        assert!(matches!(
            b.intercept(line("@batch=zz PRIVMSG #c :lost"), &c),
            Step::Consumed
        ));
        assert!(matches!(
            b.intercept(line("@batch=zz TAGMSG #c"), &c),
            Step::Consumed
        ));
        assert!(matches!(
            b.intercept(line("@batch=a PRIVMSG #c :in"), &c),
            Step::Consumed
        ));
        // Unknown close is ignored; ours finishes.
        assert!(matches!(b.intercept(line("BATCH -zz"), &c), Step::Consumed));
        let r = ready(vec![b.intercept(line("BATCH -a"), &c)]);
        assert_eq!(r.text, "in");
    }

    #[test]
    fn opening_errors() {
        let c = full();
        let mut b = Batches::default();
        let cases = [
            ("BATCH", "BATCH needs a reference tag"),
            ("BATCH +", "BATCH needs a reference tag"),
            ("BATCH x draft/multiline #c", "BATCH needs a reference tag"),
            ("BATCH +a chathistory #c", "Unsupported batch type"),
            ("BATCH +a draft/multiline", "Multiline batch needs a target"),
        ];
        for (l, why) in cases {
            assert_eq!(
                fail_of(&b.intercept(line(l), &c)),
                &Fail::Invalid(why),
                "{l}"
            );
            assert!(b.open.is_none());
        }
        let no_cap = caps(&[CAP, "message-tags"]);
        assert!(matches!(
            fail_of(&b.intercept(line("BATCH +a draft/multiline #c"), &no_cap)),
            Fail::Invalid(w) if w.starts_with("Negotiate")
        ));
        // Second open is refused; the first keeps collecting.
        b.intercept(line("BATCH +a draft/multiline #c"), &c);
        assert_eq!(
            fail_of(&b.intercept(line("BATCH +b draft/multiline #c"), &c)),
            &Fail::Invalid("Another multiline batch is already open")
        );
        assert!(matches!(
            b.intercept(line("@batch=b PRIVMSG #c :dropped"), &c),
            Step::Consumed
        ));
        b.intercept(line("@batch=a PRIVMSG #c :kept"), &c);
        assert!(matches!(b.intercept(line("BATCH -b"), &c), Step::Consumed));
        assert_eq!(ready(vec![b.intercept(line("BATCH -a"), &c)]).text, "kept");
    }

    fn fails_with(lines: &[&str]) -> Fail {
        let mut b = Batches::default();
        let c = full();
        let mut all = vec!["BATCH +r draft/multiline #c"];
        all.extend_from_slice(lines);
        all.push("@batch=r PRIVMSG #c :swallowed after the failure");
        all.push("BATCH -r");
        let steps = feed(&mut b, &all, &c);
        let fails: Vec<&Fail> = steps
            .iter()
            .filter_map(|s| match s {
                Step::Fail(f) => Some(f),
                Step::Ready(r) => panic!("delivered: {r:?}"),
                _ => None,
            })
            .collect();
        assert_eq!(fails.len(), 1, "exactly one FAIL: {steps:?}");
        assert!(b.open.is_none());
        fails[0].clone()
    }

    /// A batch whose lines are each fine but which fails when it closes.
    fn fails_at_close(lines: &[&str]) -> Fail {
        let mut b = Batches::default();
        let c = full();
        b.intercept(line("BATCH +r draft/multiline #c"), &c);
        for l in lines {
            assert!(matches!(b.intercept(line(l), &c), Step::Consumed), "{l}");
        }
        let step = b.intercept(line("BATCH -r"), &c);
        assert!(b.open.is_none());
        fail_of(&step).clone()
    }

    #[test]
    fn line_errors() {
        assert_eq!(
            fails_with(&["@batch=r PRIVMSG #c :a", "@batch=r NOTICE #c :b"]),
            Fail::Invalid(INVALID)
        );
        assert_eq!(fails_with(&["@batch=r TAGMSG #c"]), Fail::Invalid(INVALID));
        assert_eq!(fails_with(&["@batch=r PRIVMSG #c"]), Fail::Invalid(INVALID));
        assert_eq!(
            fails_with(&["@batch=r PRIVMSG :text"]),
            Fail::Invalid(INVALID)
        );
        assert_eq!(
            fails_with(&["@batch=r PRIVMSG #d :a"]),
            Fail::InvalidTarget {
                batch: "#c".into(),
                provided: "#d".into()
            }
        );
        assert!(matches!(
            fails_with(&["@batch=r;+note=x PRIVMSG #c :a"]),
            Fail::Invalid(w) if w.starts_with("Only batch")
        ));
        assert_eq!(
            fails_with(&["@batch=r PRIVMSG #c :a\u{1}b"]),
            Fail::Invalid("Invalid multiline batch with control characters")
        );
        assert_eq!(
            fails_with(&[
                "@batch=r PRIVMSG #c :hello ",
                "@batch=r;draft/multiline-concat PRIVMSG #c :",
            ]),
            Fail::Invalid("Invalid multiline batch with concatenated blank line")
        );
        assert_eq!(
            fails_at_close(&["@batch=r PRIVMSG #c :", "@batch=r PRIVMSG #c :"]),
            Fail::Invalid("Invalid multiline batch with blank lines only")
        );
        assert_eq!(
            fails_at_close(&[]),
            Fail::Invalid("Invalid multiline batch with no lines")
        );
    }

    #[test]
    fn limits_are_inclusive() {
        let c = full();
        // Exactly max-lines, all concat: accepted.
        let mut b = Batches::default();
        b.intercept(line("BATCH +r draft/multiline #c"), &c);
        b.intercept(line("@batch=r PRIVMSG #c :x"), &c);
        for _ in 1..MAX_LINES {
            b.intercept(line("@batch=r;draft/multiline-concat PRIVMSG #c :x"), &c);
        }
        assert_eq!(
            ready(vec![b.intercept(line("BATCH -r"), &c)]).text.len(),
            MAX_LINES
        );
        let many: Vec<String> = (0..=MAX_LINES)
            .map(|_| "@batch=r PRIVMSG #c :x".to_string())
            .collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(fails_with(&refs), Fail::MaxLines);

        // Exactly max-bytes, separators counted: accepted; one more byte fails.
        let a = "a".repeat(8000);
        let tail = "b".repeat(MAX_BYTES - 8000 - 1 - 8000 - 1);
        let l1 = format!("@batch=r PRIVMSG #c :{a}");
        let l3 = format!("@batch=r PRIVMSG #c :{tail}");
        let mut b = Batches::default();
        let r = ready(feed(
            &mut b,
            &[
                "BATCH +r draft/multiline #c",
                l1.as_str(),
                l1.as_str(),
                l3.as_str(),
                "BATCH -r",
            ],
            &c,
        ));
        assert_eq!(r.text.len(), MAX_BYTES);
        let l3_over = format!("@batch=r PRIVMSG #c :{tail}b");
        assert_eq!(
            fails_with(&[l1.as_str(), l1.as_str(), l3_over.as_str()]),
            Fail::MaxBytes
        );
        // A concat line adds no separator byte.
        let l3_concat = format!("@batch=r;draft/multiline-concat PRIVMSG #c :{tail}b");
        let mut b = Batches::default();
        let r = ready(feed(
            &mut b,
            &[
                "BATCH +r draft/multiline #c",
                l1.as_str(),
                l1.as_str(),
                l3_concat.as_str(),
                "BATCH -r",
            ],
            &c,
        ));
        assert_eq!(r.text.len(), MAX_BYTES);
    }

    #[test]
    fn free_lines_and_poison() {
        let c = full();
        let mut b = Batches::default();
        let open = line("BATCH +r draft/multiline #c");
        assert!(!b.is_free(&open), "opening BATCH is charged");
        b.intercept(open, &c);
        assert!(b.is_free(&line("@batch=r PRIVMSG #c :x")));
        assert!(b.is_free(&line("BATCH -r")));
        assert!(!b.is_free(&line("BATCH -other")));
        assert!(!b.is_free(&line("@batch=other PRIVMSG #c :x")));
        assert!(!b.is_free(&line("PRIVMSG #c :x")));
        assert!(b.poison(&line("PING :x")).is_none());
        assert_eq!(
            b.poison(&line("@batch=r PRIVMSG #c :x")),
            Some(Fail::Invalid(INVALID))
        );
        // Discarding: lines are no longer free, and are swallowed.
        assert!(!b.is_free(&line("@batch=r PRIVMSG #c :x")));
        assert!(b.poison(&line("@batch=r PRIVMSG #c :x")).is_none());
        assert!(matches!(
            b.intercept(line("@batch=r PRIVMSG #c :x"), &c),
            Step::Consumed
        ));
        assert!(matches!(b.intercept(line("BATCH -r"), &c), Step::Consumed));
        assert!(b.open.is_none());
        // A refused close ends the batch.
        b.intercept(line("BATCH +s draft/multiline #c"), &c);
        assert!(b.poison(&line("BATCH -s")).is_some());
        assert!(b.open.is_none());
    }

    #[test]
    fn fail_lines() {
        assert_eq!(
            Fail::MaxBytes.line("srv"),
            ":srv FAIL BATCH MULTILINE_MAX_BYTES 16384 :Multiline batch max-bytes exceeded\r\n"
        );
        assert_eq!(
            Fail::MaxLines.line("srv"),
            ":srv FAIL BATCH MULTILINE_MAX_LINES 200 :Multiline batch max-lines exceeded\r\n"
        );
        assert_eq!(
            Fail::InvalidTarget {
                batch: "#foo".into(),
                provided: "#bar".into()
            }
            .line("srv"),
            ":srv FAIL BATCH MULTILINE_INVALID_TARGET #foo #bar :Invalid multiline target\r\n"
        );
        assert_eq!(
            Fail::Invalid(INVALID).line("srv"),
            ":srv FAIL BATCH MULTILINE_INVALID :Invalid multiline batch\r\n"
        );
    }

    fn sample() -> Ready {
        let mut b = Batches::default();
        ready(feed(
            &mut b,
            &[
                "@+note=x BATCH +c draft/multiline #lab",
                "@batch=c PRIVMSG #lab :  hello  ",
                "@batch=c PRIVMSG #lab :",
                "@batch=c PRIVMSG #lab :how is ",
                "@batch=c;draft/multiline-concat PRIVMSG #lab :everyone?",
                "BATCH -c",
            ],
            &full(),
        ))
    }

    /// Build the bus payload the way the message arm does.
    fn payload(r: &Ready) -> String {
        let p = "a!a@dsc.local";
        let head = opening(Some(r), p, "PRIVMSG", "#lab", "ignored");
        let head = prepend_tag(&head, "time", "2026-12-29T10:00:00.000Z");
        let head = prepend_tag(&head, "msgid", "dsc9");
        let head = prepend_tag(&head, "account", "a");
        let head = prepend_tag_block(&head, "+note=x");
        close(Some(r), head, p)
    }

    fn wire(s: &str) -> Vec<&str> {
        s.split("\r\n").filter(|l| !l.is_empty()).collect()
    }

    #[test]
    fn single_line_helpers_are_unchanged() {
        assert_eq!(
            opening(None, "a!b@c", "NOTICE", "#x", " hi "),
            ":a!b@c NOTICE #x : hi \r\n"
        );
        assert_eq!(close(None, "LINE\r\n".into(), "a!b@c"), "LINE\r\n");
        let h = HistMsg {
            id: 3,
            channel: "#x".into(),
            ts_ms: 0,
            prefix: "a!b@c".into(),
            text: "t".into(),
            deleted: false,
        };
        assert_eq!(stored_opening(None, &h), h.tagged_privmsg());
        assert!(!is_payload(&h.tagged_privmsg()));
        assert!(!is_payload(":a!b@c BATCH +x draft/multiline #x\r\n"));
        assert!(!is_payload("@a=b :a!b@c PRIVMSG #x :y\r\n:s PING x\r\n"));
        assert!(!is_payload("no newline"));
    }

    #[test]
    fn capable_recipient_gets_the_batch() {
        let r = sample();
        let reference = r.reference.clone();
        let p = payload(&r);
        assert!(is_payload(&p));
        let out = adapt(&p, &full(), None);
        let want_head = format!(
            "@+note=x;account=a;msgid=dsc9;time=2026-12-29T10:00:00.000Z :a!a@dsc.local BATCH +{reference} draft/multiline #lab"
        );
        let inner = format!("@batch={reference} :a!a@dsc.local PRIVMSG #lab :");
        assert_eq!(
            wire(&out),
            vec![
                want_head,
                format!("{inner}  hello  "),
                inner.clone(),
                format!("{inner}how is "),
                format!(
                    "@batch={reference};draft/multiline-concat :a!a@dsc.local PRIVMSG #lab :everyone?"
                ),
                format!(":a!a@dsc.local BATCH -{reference}"),
            ]
        );
        assert!(out.ends_with("\r\n"));
        // Opening tags follow the recipient's caps; batch tags stay.
        let bare = adapt(&p, &caps(&["batch", CAP]), Some("outer"));
        let lines = wire(&bare);
        assert_eq!(
            lines[0],
            format!("@batch=outer :a!a@dsc.local BATCH +{reference} draft/multiline #lab")
        );
        assert!(lines[1].starts_with(&format!("@batch={reference} ")));
        assert_eq!(lines.len(), 6);
    }

    #[test]
    fn fallback_recipient_gets_lines_without_blanks() {
        let p = payload(&sample());
        let out = adapt(
            &p,
            &caps(&["message-tags", "server-time", "account-tag"]),
            None,
        );
        let t = "time=2026-12-29T10:00:00.000Z";
        assert_eq!(
            wire(&out),
            vec![
                format!("@+note=x;account=a;msgid=dsc9;{t} :a!a@dsc.local PRIVMSG #lab :  hello  "),
                format!("@account=a;{t} :a!a@dsc.local PRIVMSG #lab :how is "),
                format!("@account=a;{t} :a!a@dsc.local PRIVMSG #lab :everyone?"),
            ]
        );
        // No caps at all: plain lines; with batch only, nested in `outer`.
        let plain = adapt(&p, &HashSet::new(), None);
        assert_eq!(
            wire(&plain),
            vec![
                ":a!a@dsc.local PRIVMSG #lab :  hello  ",
                ":a!a@dsc.local PRIVMSG #lab :how is ",
                ":a!a@dsc.local PRIVMSG #lab :everyone?",
            ]
        );
        let nested = adapt(&p, &caps(&["batch"]), Some("chathist"));
        assert!(wire(&nested)
            .iter()
            .all(|l| l.starts_with("@batch=chathist :a!a@dsc.local PRIVMSG #lab :")));
        assert_eq!(adapt("", &full(), None), "");
        // Malformed inner lines are skipped rather than sent.
        let odd =
            ":a BATCH +z draft/multiline #x\r\n@batch=z :a PRIVMSG\r\n@batch=z\r\n:a BATCH -z\r\n";
        assert_eq!(adapt(odd, &HashSet::new(), None), "");
    }

    #[test]
    fn close_stamps_time_once() {
        let r = sample();
        let untimed = close(
            Some(&r),
            opening(Some(&r), "a!a@h", "PRIVMSG", "#lab", ""),
            "a!a@h",
        );
        assert!(untimed.starts_with("@time="), "{untimed}");
        let h = HistMsg {
            id: 4,
            channel: "#lab".into(),
            ts_ms: 1_000,
            prefix: "a!a@h".into(),
            text: r.text.clone(),
            deleted: false,
        };
        let stored = close(Some(&r), stored_opening(Some(&r), &h), "a!a@h");
        assert!(
            stored.starts_with("@msgid=dsc4;time=1970-01-01T00:00:01.000Z :a!a@h BATCH +"),
            "{stored}"
        );
        assert_eq!(stored.matches("time=").count(), 1, "{stored}");
    }

    #[test]
    fn split_text_segments_and_chunks() {
        assert_eq!(
            split_text("a\n\nb", None),
            vec![
                Part {
                    text: "a".into(),
                    concat: false
                },
                Part {
                    text: "".into(),
                    concat: false
                },
                Part {
                    text: "b".into(),
                    concat: false
                },
            ]
        );
        let words = "word ".repeat(180);
        let parts = split_text(&words, Some(REPLAY_CHUNK_BYTES));
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|p| p.text.len() <= REPLAY_CHUNK_BYTES));
        assert!(!parts[0].concat && parts[1].concat && parts[2].concat);
        assert!(parts[0].text.ends_with(' '), "space kept at the cut");
        assert_eq!(combine(&parts), words);
        // No usable space: cut at a UTF-8 boundary.
        let wide = "é".repeat(300); // 600 bytes
        let parts = split_text(&wide, Some(REPLAY_CHUNK_BYTES));
        assert_eq!(parts[0].text.len(), 350);
        assert_eq!(combine(&parts), wide);
        let odd = format!("x{}", "é".repeat(300));
        let parts = split_text(&odd, Some(REPLAY_CHUNK_BYTES));
        assert_eq!(parts[0].text.len(), 349, "not inside a 2-byte char");
        assert_eq!(combine(&parts), odd);
        // A space too early in the window is ignored.
        let early = format!("a {}", "b".repeat(400));
        assert_eq!(
            split_text(&early, Some(REPLAY_CHUNK_BYTES))[0].text.len(),
            350
        );
        // Wider-than-limit first character.
        assert_eq!(split_point("€€", 1), 3);
    }

    fn row(text: &str) -> HistMsg {
        HistMsg {
            id: 7,
            channel: "#lab".into(),
            ts_ms: 1_700_000_000_000,
            prefix: "a!a@dsc.local".into(),
            text: text.into(),
            deleted: false,
        }
    }

    #[test]
    fn replay_single_line_rows_as_before() {
        let h = row(&"x".repeat(1000));
        let c = full();
        let legacy = prepend_tag(
            &adapt_bus_line(&h.tagged_privmsg(), &c),
            "batch",
            "chathist",
        );
        assert_eq!(replay(&h, &c, Some("chathist"), false), legacy);
        let short = row("short");
        assert_eq!(
            replay(&short, &c, None, true),
            adapt_bus_line(&short.tagged_privmsg(), &c)
        );
    }

    #[test]
    fn replay_multiline_rows() {
        let h = row("one\n\ntwo");
        let nested = replay(&h, &full(), Some("chathist"), true);
        let lines = wire(&nested);
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(lines[0].starts_with(
            "@batch=chathist;msgid=dsc7;time=2023-11-14T22:13:20.000Z :a!a@dsc.local BATCH +ml"
        ));
        assert!(lines[0].ends_with(" draft/multiline #lab"));
        assert!(
            lines[2].ends_with("PRIVMSG #lab :"),
            "blank kept: {lines:?}"
        );
        assert!(lines[4].starts_with(":a!a@dsc.local BATCH -ml"));
        assert!(!nested.trim_end().contains("\n\n"));

        let split = replay(&h, &caps(&["message-tags"]), None, false);
        assert_eq!(
            wire(&split),
            vec![
                "@msgid=dsc7;time=2023-11-14T22:13:20.000Z :a!a@dsc.local PRIVMSG #lab :one",
                "@time=2023-11-14T22:13:20.000Z :a!a@dsc.local PRIVMSG #lab :two",
            ]
        );
        // Org mode chunks a long single segment with concat.
        let long = row(&"word ".repeat(180));
        let out = replay(&long, &full(), None, true);
        assert_eq!(out.matches(CONCAT_TAG).count(), 2, "{out}");
        for l in wire(&out) {
            assert!(l.len() < 512, "{l}");
        }
    }

    #[test]
    fn replay_deleted_row_is_one_placeholder_line() {
        let want = concat!(
            "@msgid=dsc7;time=2023-11-14T22:13:20.000Z ",
            ":a!a@dsc.local PRIVMSG #lab :[message deleted]"
        );
        // Stored blanked, as redact leaves it; also a row whose text was
        // somehow kept (multiline, long): never split, never batched.
        let long = "word ".repeat(180);
        for text in ["", "one\n\ntwo", long.as_str()] {
            let mut h = row(text);
            h.deleted = true;
            for (c, org_on) in [(full(), true), (caps(&["message-tags"]), false)] {
                let out = replay(&h, &c, None, org_on);
                assert_eq!(wire(&out), vec![want], "{text:?}");
                assert!(!out.contains("BATCH"), "{out}");
            }
            let batched = replay(&h, &full(), Some("chathist"), true);
            assert_eq!(
                wire(&batched),
                vec![format!("@batch=chathist;{}", &want[1..])]
            );
        }
        // Without message-tags the placeholder still goes out (not skipped).
        let mut h = row("");
        h.deleted = true;
        assert_eq!(
            replay(&h, &HashSet::new(), None, true),
            ":a!a@dsc.local PRIVMSG #lab :[message deleted]\r\n"
        );
    }

    #[test]
    fn maximum_batch_is_one_outbox_entry_within_the_ws_buffer() {
        // 200 concat lines totalling max-bytes, a 30-byte nick and user, a
        // 50-byte channel, and a 4 KiB client tag block: one entry, < 64 KiB.
        let chan = format!("#{}", "c".repeat(49));
        let mut b = Batches::default();
        let c = full();
        let tags = format!("+big={}", "v".repeat(4090));
        b.intercept(
            line(&format!("@{tags} BATCH +r draft/multiline {chan}")),
            &c,
        );
        let chunk = MAX_BYTES / MAX_LINES;
        for i in 0..MAX_LINES {
            let n = if i + 1 == MAX_LINES {
                MAX_BYTES - chunk * (MAX_LINES - 1)
            } else {
                chunk
            };
            let concat = if i == 0 {
                ""
            } else {
                ";draft/multiline-concat"
            };
            let step = b.intercept(
                line(&format!(
                    "@batch=r{concat} PRIVMSG {chan} :{}",
                    "z".repeat(n)
                )),
                &c,
            );
            assert!(matches!(step, Step::Consumed), "{i}: {step:?}");
        }
        let r = ready(vec![b.intercept(line("BATCH -r"), &c)]);
        assert_eq!(r.text.len(), MAX_BYTES);
        let p = format!("{0}!{0}@dsc.local", "n".repeat(30));
        let head = prepend_tag_block(
            &prepend_tag(
                &opening(Some(&r), &p, "PRIVMSG", &chan, ""),
                "msgid",
                "dse-1-1",
            ),
            &tags,
        );
        let entry = close(Some(&r), head, &p);
        assert!(entry.len() < 64 * 1024, "{} bytes", entry.len());
        for out in [
            adapt(&entry, &c, None),
            adapt(&entry, &HashSet::new(), None),
        ] {
            assert!(out.len() < 64 * 1024);
            assert!(wire(&out).iter().all(|l| !l.contains('\n')));
        }
    }
}
