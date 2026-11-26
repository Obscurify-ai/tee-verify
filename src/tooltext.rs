//! Tool calling as text, for encrypted chats.
//!
//! An encrypted request may carry only `{role, content}` messages, and the
//! gateway encrypts message content only: `tools`, `tool_calls` and tool
//! results sent as API fields would travel in plain text (a request with
//! `tools` is answered, and its `tool_calls` come back unencrypted). So they
//! travel inside the encrypted text instead:
//!
//! - the tool list goes into the system message,
//! - the model writes each call as a tagged block,
//!   `<tool_call_xxxxxxxx>{"name": .., "arguments": {..}}</tool_call_xxxxxxxx>`,
//! - results go back as `<tool_result>` blocks in a user message.
//!
//! [`ToolText::to_text_messages`] turns an ordinary OpenAI chat request into
//! that form, and [`Parser`] turns the model's text back into ordinary tool
//! calls, so the app on top sees a normal tool-calling model. The tool runs on
//! the client, outside the enclave; the enclave never runs tools.
//!
//! The tag carries a random part, new for each [`ToolText`], that no file or
//! web page can know: a block quoted from a file or a tool result can't become
//! a real call, and arguments that happen to contain a closing tag can't cut a
//! call short. Write the whole history with the current tag on every request
//! (this module does), so a resumed conversation stays consistent.

use crate::e2ee::Error;
use serde::Serialize;
use serde_json::{json, Value};

/// Name of the call a client gets when the model's call can't be run: the
/// error in its arguments tells the model what to fix.
pub const INVALID_TOOL_CALL: &str = "invalid_tool_call";

/// One tool call pulled out of the model's text.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolCall {
    pub name: String,
    pub arguments: Value,
}

/// The tag for one run (one conversation, or one process).
#[derive(Debug, Clone)]
pub struct ToolText {
    tag: String,
}

fn text_of(content: &Value) -> Result<String, Error> {
    match content {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        Value::Array(parts) => {
            let mut out = Vec::with_capacity(parts.len());
            for p in parts {
                match p.get("text").and_then(Value::as_str) {
                    Some(t) => out.push(t.to_string()),
                    None => {
                        return Err(Error(
                            "Encrypted models take text only: this message has an image or a file. Pick another model for it.".into(),
                        ))
                    }
                }
            }
            Ok(out.join("\n\n"))
        }
        other => Ok(other.to_string()),
    }
}

/// The gateway turns decrypted content that parses as a JSON array into
/// structured content; keep text that looks like one as text.
fn keep_as_text(s: String) -> String {
    let t = s.trim();
    if t.starts_with('[') && serde_json::from_str::<Value>(t).is_ok() {
        return format!("Text:\n{s}");
    }
    s
}

fn parse_args(v: &Value) -> Value {
    match v {
        Value::String(s) if s.trim().is_empty() => json!({}),
        Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| json!({ "raw": s })),
        Value::Null => json!({}),
        other => other.clone(),
    }
}

impl ToolText {
    /// A new random tag (`tool_call_` and 8 hex digits).
    pub fn new() -> Self {
        let mut bytes = [0u8; 4];
        getrandom::getrandom(&mut bytes).expect("system randomness");
        Self { tag: format!("tool_call_{}", hex::encode(bytes)) }
    }

    /// Reuse a tag (`tool_call_` and 8 lowercase hex digits), e.g. one saved with a conversation.
    pub fn with_tag(tag: &str) -> Result<Self, Error> {
        let ok = tag.strip_prefix("tool_call_").is_some_and(|h| h.len() == 8 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        if !ok {
            return Err(Error("A tool-call tag is tool_call_ and 8 lowercase hex digits.".into()));
        }
        Ok(Self { tag: tag.to_string() })
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    fn open(&self) -> String {
        format!("<{}>", self.tag)
    }

    fn close(&self) -> String {
        format!("</{}>", self.tag)
    }

    /// The system-prompt section that lists the tools and says how to call them.
    pub fn tools_section(&self, tools: &[Value]) -> String {
        let list: Vec<Value> = tools
            .iter()
            .map(|t| {
                let f = t.get("function").unwrap_or(t);
                json!({ "name": f.get("name"), "description": f.get("description"), "parameters": f.get("parameters").or_else(|| f.get("input_schema")) })
            })
            .collect();
        let (open, close) = (self.open(), self.close());
        [
            "# Tools".to_string(),
            String::new(),
            "You can use the tools below. To call one, write a block exactly like this, with valid JSON inside:".into(),
            String::new(),
            open.clone(),
            r#"{"name": "TOOL_NAME", "arguments": {"ARG": "VALUE"}}"#.into(),
            close,
            String::new(),
            format!("Use exactly that tag, {open}, and nothing else: blocks with any other tag are ignored. You may write several blocks in one reply. After your last block, stop: the results come back in the next message as <tool_result> blocks. Never write a <tool_result> yourself, and don't put a block inside a code fence."),
            String::new(),
            "Available tools, with a JSON Schema for each one's arguments:".into(),
            Value::Array(list).to_string(),
        ]
        .join("\n")
    }

    fn call_block(&self, name: &str, arguments: &Value) -> String {
        format!("{}\n{}\n{}", self.open(), json!({ "name": name, "arguments": arguments }), self.close())
    }

    /// An OpenAI chat request (`messages`, optional `tools`) as text-only
    /// messages, `[{"role", "content"}]`: system and developer messages joined
    /// into one system message with the tool list appended, assistant tool calls
    /// written as tagged blocks, tool results as `<tool_result>` blocks in user
    /// messages, consecutive same-role messages merged. Images and files are
    /// refused (text only).
    pub fn to_text_messages(&self, body: &Value) -> Result<Vec<Value>, Error> {
        let messages = body.get("messages").and_then(Value::as_array).ok_or_else(|| Error("The request has no messages.".into()))?;
        let tools = body.get("tools").and_then(Value::as_array).cloned().unwrap_or_default();
        let role = |m: &Value| m.get("role").and_then(Value::as_str).unwrap_or("user").to_string();
        let mut out: Vec<(String, String)> = Vec::new();
        let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        // What an INVALID_TOOL_CALL said was wrong, by call id: the app can't run that call (it
        // answers "no such tool"), so its result is this instead, for the model to fix.
        let mut invalid: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let push = |out: &mut Vec<(String, String)>, role: &str, content: String| match out.last_mut() {
            Some((r, c)) if r == role && role != "system" => {
                c.push_str("\n\n");
                c.push_str(&content);
            }
            _ => out.push((role.to_string(), content)),
        };

        let mut system: Vec<String> = Vec::new();
        for m in messages.iter().filter(|m| matches!(role(m).as_str(), "system" | "developer")) {
            system.push(text_of(m.get("content").unwrap_or(&Value::Null))?);
        }
        if !tools.is_empty() {
            system.push(self.tools_section(&tools));
        }
        if !system.is_empty() {
            out.push(("system".into(), system.join("\n\n")));
        }
        for m in messages {
            let content = m.get("content").unwrap_or(&Value::Null);
            match role(m).as_str() {
                "system" | "developer" => {}
                "assistant" => {
                    let mut parts = vec![text_of(content)?];
                    for c in m.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                        let f = c.get("function").unwrap_or(c);
                        let name = f.get("name").and_then(Value::as_str).unwrap_or("tool");
                        let arguments = parse_args(f.get("arguments").unwrap_or(&Value::Null));
                        if let Some(id) = c.get("id").and_then(Value::as_str) {
                            names.insert(id.to_string(), name.to_string());
                            if name == INVALID_TOOL_CALL {
                                let error = arguments.get("error").and_then(Value::as_str).unwrap_or("The call couldn't be run.");
                                invalid.insert(id.to_string(), error.to_string());
                            }
                        }
                        parts.push(self.call_block(name, &arguments));
                    }
                    let text = parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join("\n");
                    push(&mut out, "assistant", if text.is_empty() { "(no text)".into() } else { text });
                }
                "tool" => {
                    let id = m.get("tool_call_id").and_then(Value::as_str).unwrap_or("");
                    let name = names.get(id).cloned().or_else(|| m.get("name").and_then(Value::as_str).map(str::to_string)).unwrap_or_else(|| "tool".into());
                    let result = json!({ "name": name, "id": id }); // attribute values, JSON-escaped
                    let text = match invalid.get(id) {
                        Some(error) => error.clone(),
                        None => text_of(content)?,
                    };
                    push(&mut out, "user", format!("<tool_result name={} id={}>\n{}\n</tool_result>", result["name"], result["id"], text));
                }
                _ => push(&mut out, "user", text_of(content)?),
            }
        }
        Ok(out.into_iter().map(|(role, content)| json!({ "role": role, "content": keep_as_text(content) })).collect())
    }

    /// A parser for one reply. A call to a tool the request didn't offer is
    /// still returned; the app decides what to do with it.
    pub fn parser(&self) -> Parser {
        Parser { open: self.open(), close: self.close(), buf: String::new(), all: String::new(), calls: Vec::new(), in_call: false, saw_call: false, native: false }
    }
}

impl Default for ToolText {
    fn default() -> Self {
        Self::new()
    }
}

/// Streams a reply's text and pulls the tagged blocks out of it.
#[derive(Debug)]
pub struct Parser {
    open: String,
    close: String,
    buf: String,
    all: String,
    calls: Vec<ToolCall>,
    in_call: bool,
    saw_call: bool,
    /// A call in the model's own format began: nothing after it is shown.
    native: bool,
}

/// The rest of a reply once it has ended.
#[derive(Debug, Serialize)]
pub struct Ending {
    /// Text not yet returned by [`Parser::push`].
    pub text: String,
    pub calls: Vec<ToolCall>,
}

/// Markup a model writes when it falls back on its own tool-call format.
const NATIVE_MARKERS: &[&str] = &["<tool_call", "<function_call", "<|tool_call", "<function=", "[tool_calls]"];

fn looks_like_native_call(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    NATIVE_MARKERS.iter().any(|m| lower.contains(m))
}

/// Where a native-format call begins in `buf`, if one does: a marker that isn't the start of
/// `open` (our own tag, whose first part looks the same).
fn native_start(buf: &str, open: &str) -> Option<usize> {
    let lower = buf.to_ascii_lowercase();
    NATIVE_MARKERS
        .iter()
        .flat_map(|m| lower.match_indices(m).map(|(i, _)| i))
        .filter(|&i| !open.starts_with(&buf[i..]) && !buf[i..].starts_with(open))
        .min()
}

/// The longest tail of `buf` that could still grow into `marker` (ASCII case ignored).
fn partial_tail(buf: &str, marker: &str) -> usize {
    (1..marker.len().min(buf.len() + 1))
        .rev()
        .find(|&k| buf.is_char_boundary(buf.len() - k) && marker.as_bytes()[..k].eq_ignore_ascii_case(&buf.as_bytes()[buf.len() - k..]))
        .unwrap_or(0)
}

impl Parser {
    /// Feed the next piece of the reply; returns the text that is safe to show
    /// now. Text after the first call is not shown (it is usually the model
    /// talking past its own call), nor is a call in the model's own format and
    /// what follows it (it never runs: see [`Parser::finish`]).
    pub fn push(&mut self, text: &str) -> String {
        self.buf.push_str(text);
        self.all.push_str(text);
        let mut shown = String::new();
        loop {
            if !self.in_call {
                let own = self.buf.find(&self.open);
                if !self.saw_call && !self.native {
                    if let Some(i) = native_start(&self.buf, &self.open).filter(|&i| own.is_none_or(|o| i < o)) {
                        shown.push_str(&self.buf[..i]);
                        self.buf.drain(..i);
                        self.native = true;
                    }
                }
                if let Some(i) = self.buf.find(&self.open) {
                    if !self.saw_call && !self.native {
                        shown.push_str(&self.buf[..i]);
                    }
                    self.buf.drain(..i + self.open.len());
                    self.in_call = true;
                    self.saw_call = true;
                    continue;
                }
                // Hold back a tail that could be the start of the opening tag, or of a native call.
                let mut hold = partial_tail(&self.buf, &self.open);
                if !self.native {
                    hold = NATIVE_MARKERS.iter().map(|m| partial_tail(&self.buf, m)).fold(hold, usize::max);
                }
                let cut = self.buf.len() - hold;
                if !self.saw_call && !self.native {
                    shown.push_str(&self.buf[..cut]);
                }
                self.buf.drain(..cut);
                return shown;
            }
            let Some(j) = self.buf.find(&self.close) else { return shown };
            let raw: String = self.buf.drain(..j).collect();
            self.buf.drain(..self.close.len());
            self.calls.push(parse_call(&raw));
            self.in_call = false;
        }
    }

    /// The reply has ended: what is left to show, and the calls found. A reply
    /// cut off inside a block still yields that call (it may not parse); a
    /// reply with no tagged block but a native-format call yields one
    /// [`INVALID_TOOL_CALL`] telling the model the right tag, so it can retry.
    pub fn finish(mut self) -> Ending {
        let mut text = String::new();
        if self.in_call {
            let raw = std::mem::take(&mut self.buf);
            self.calls.push(parse_call(&raw));
        } else if !self.saw_call && !self.native {
            text = std::mem::take(&mut self.buf);
        }
        if self.calls.is_empty() && looks_like_native_call(&self.all) {
            self.calls.push(ToolCall {
                name: INVALID_TOOL_CALL.into(),
                arguments: json!({ "error": format!("Nothing ran: tool calls must be written as {}{{\"name\": ..., \"arguments\": {{...}}}}{}, with exactly that tag and JSON inside. Write the call again in that form.", self.open, self.close) }),
            });
        }
        Ending { text, calls: self.calls }
    }
}

fn parse_call(raw: &str) -> ToolCall {
    let mut body = raw.trim();
    if let Some(rest) = body.strip_prefix("```json").or_else(|| body.strip_prefix("```")) {
        body = rest.trim_start();
    }
    if let Some(rest) = body.strip_suffix("```") {
        body = rest.trim_end();
    }
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        let f = v.get("function");
        let name = v.get("name").or_else(|| v.get("tool")).or_else(|| f.and_then(|f| f.get("name"))).and_then(Value::as_str);
        // Arguments under one of the usual keys, or else written next to the name.
        let args = v
            .get("arguments")
            .or_else(|| v.get("parameters"))
            .or_else(|| v.get("input"))
            .or_else(|| f.and_then(|f| f.get("arguments")))
            .cloned()
            .unwrap_or_else(|| {
                let mut rest = v.as_object().cloned().unwrap_or_default();
                for k in ["name", "tool", "function", "type", "id"] {
                    rest.remove(k);
                }
                Value::Object(rest)
            });
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            return ToolCall { name: name.to_string(), arguments: parse_args(&args) };
        }
    }
    let raw: String = body.chars().take(2000).collect();
    ToolCall {
        name: INVALID_TOOL_CALL.into(),
        arguments: json!({ "error": "The tool-call block was not valid JSON with a name and arguments.", "raw": raw }),
    }
}
