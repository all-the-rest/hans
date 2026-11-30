export const UI = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hans</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0d1117;
    --panel: #161b22;
    --panel-2: #1c232c;
    --line: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #2f81f7;
    --accent-2: #1f6feb;
    --danger: #f85149;
    --ok: #3fb950;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font: 15px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  }
  #app { display: flex; height: 100%; min-height: 0; }
  aside {
    width: 290px;
    flex: 0 0 290px;
    background: var(--panel);
    border-right: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    min-height: 0;
  }
  .brand { display: flex; align-items: baseline; gap: 8px; padding: 18px 18px 10px; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
  .brand small { color: var(--muted); font-size: 11px; font-weight: 500; }
  #new {
    margin: 8px 14px 12px;
    padding: 9px 12px;
    border: 1px solid var(--line);
    border-radius: 8px;
    background: var(--panel-2);
    color: var(--text);
    font: inherit;
    font-weight: 600;
    cursor: pointer;
  }
  #new:hover { border-color: var(--accent); }
  #sessions { flex: 1; overflow-y: auto; padding: 0 8px 12px; min-height: 0; }
  .session {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 9px 10px;
    margin-bottom: 2px;
    border: 0;
    border-radius: 7px;
    background: transparent;
    color: var(--text);
    font: inherit;
    text-align: left;
    cursor: pointer;
  }
  .session:hover { background: var(--panel-2); }
  .session.active { background: #1f2a37; box-shadow: inset 2px 0 0 var(--accent); }
  .session .label { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .session .when { color: var(--muted); font-size: 11px; flex: 0 0 auto; }
  .session .del {
    flex: 0 0 auto; border: 0; background: transparent; color: var(--muted);
    font-size: 16px; line-height: 1; cursor: pointer; padding: 2px 4px; border-radius: 4px;
    visibility: hidden;
  }
  .session:hover .del { visibility: visible; }
  .session .del:hover { color: var(--danger); background: #2d1b1b; }
  .foot { border-top: 1px solid var(--line); padding: 10px 16px; color: var(--muted); font-size: 12px; display: grid; gap: 3px; }
  .foot b { color: var(--text); font-weight: 600; }
  main { flex: 1; display: flex; flex-direction: column; min-width: 0; min-height: 0; }
  header {
    display: flex; align-items: center; gap: 12px;
    padding: 14px 22px; border-bottom: 1px solid var(--line); background: var(--panel);
  }
  header h1 { margin: 0; font-size: 15px; font-weight: 600; flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  #status { color: var(--muted); font-size: 12px; }
  #messages { flex: 1; overflow-y: auto; padding: 24px 22px; min-height: 0; }
  .wrap { max-width: 860px; margin: 0 auto; display: grid; gap: 14px; }
  .msg { display: grid; gap: 4px; }
  .msg .who { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
  .bubble { padding: 11px 14px; border-radius: 9px; border: 1px solid var(--line); background: var(--panel); white-space: pre-wrap; overflow-wrap: anywhere; }
  .msg.user .bubble { background: #17263a; border-color: #23446d; }
  .msg.assistant .bubble { background: var(--panel); }
  .msg.error .bubble { background: #2d1517; border-color: #6e2a2e; color: #ffb3b0; }
  .tool {
    border: 1px solid var(--line); border-radius: 8px; background: #10151c; overflow: hidden;
  }
  .tool summary { cursor: pointer; padding: 8px 12px; color: var(--muted); font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .tool[data-ok="false"] summary { color: #ff9d97; }
  .tool .body { border-top: 1px solid var(--line); padding: 9px 12px; display: grid; gap: 8px; }
  .tool pre { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; color: #c9d1d9; max-height: 340px; overflow: auto; }
  .tool .cmd { color: #79c0ff; }
  .empty { max-width: 620px; margin: 8vh auto; text-align: center; color: var(--muted); }
  .empty h2 { color: var(--text); font-size: 22px; margin: 0 0 8px; }
  .empty .hints { display: grid; gap: 7px; margin-top: 18px; text-align: left; font-size: 13px; }
  .empty code { background: var(--panel-2); border: 1px solid var(--line); padding: 1px 5px; border-radius: 4px; color: var(--text); }
  form#composer { display: flex; gap: 10px; align-items: flex-end; padding: 14px 22px 18px; border-top: 1px solid var(--line); background: var(--panel); }
  #input {
    flex: 1; resize: none; min-height: 46px; max-height: 210px;
    padding: 11px 13px; border-radius: 9px; border: 1px solid var(--line);
    background: var(--bg); color: var(--text); font: inherit;
  }
  #input:focus { outline: none; border-color: var(--accent); }
  #send {
    padding: 0 18px; height: 46px; border: 0; border-radius: 9px;
    background: var(--accent-2); color: #fff; font: inherit; font-weight: 600; cursor: pointer;
  }
  #send:disabled { opacity: 0.5; cursor: default; }
  @media (max-width: 760px) {
    aside { width: 100%; flex: 0 0 42%; border-right: 0; border-bottom: 1px solid var(--line); }
    #app { flex-direction: column; }
    #messages { padding: 16px 14px; }
    form#composer { padding: 12px 14px 16px; }
  }
</style>
</head>
<body>
<div id="app">
  <aside>
    <div class="brand">Hans <small id="version"></small></div>
    <button id="new" type="button">+ New session</button>
    <div id="sessions"></div>
    <div class="foot">
      <div><b id="user">…</b></div>
      <div id="sandbox"></div>
    </div>
  </aside>
  <main>
    <header><h1 id="title">Hans</h1><span id="status"></span></header>
    <section id="messages"></section>
    <form id="composer">
      <textarea id="input" placeholder="Ask Hans to inspect, build or change something in your workspace…"></textarea>
      <button id="send" type="submit">Send</button>
    </form>
  </main>
</div>
<script>
(function () {
  "use strict";
  var state = { me: null, sessions: [], session: null, busy: false, toolEls: {} };
  var $ = function (id) { return document.getElementById(id); };
  var messagesEl = $("messages");
  var inputEl = $("input");
  var sendEl = $("send");
  var statusEl = $("status");

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function api(path, options) {
    var opts = options || {};
    if (opts.body !== undefined) {
      opts.body = JSON.stringify(opts.body);
      opts.headers = Object.assign({ "content-type": "application/json" }, opts.headers || {});
    }
    opts.credentials = "same-origin";
    return fetch(path, opts).then(function (response) {
      if (response.status === 204) return null;
      return response.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        if (!response.ok) {
          throw new Error((data && data.message) || ("HTTP " + response.status));
        }
        return data;
      });
    });
  }

  function relative(ts) {
    var delta = Math.max(0, Date.now() - ts) / 1000;
    if (delta < 60) return "now";
    if (delta < 3600) return Math.floor(delta / 60) + "m";
    if (delta < 86400) return Math.floor(delta / 3600) + "h";
    return Math.floor(delta / 86400) + "d";
  }

  function setStatus(text) { statusEl.textContent = text || ""; }

  function scrollDown() { messagesEl.scrollTop = messagesEl.scrollHeight; }

  function clearMessages() {
    messagesEl.textContent = "";
    state.toolEls = {};
    var wrap = el("div", "wrap");
    wrap.id = "wrap";
    messagesEl.appendChild(wrap);
  }

  function wrapEl() { return $("wrap"); }

  function addMessage(role, text) {
    var node = el("div", "msg " + role);
    node.appendChild(el("div", "who", role === "user" ? "you" : role === "error" ? "error" : "hans"));
    node.appendChild(el("div", "bubble", text));
    wrapEl().appendChild(node);
    scrollDown();
    return node;
  }

  function addToolCall(id, name, args) {
    var details = el("details", "tool");
    details.dataset.ok = "true";
    var summary = el("summary", "", "tool · " + name + " · running…");
    details.appendChild(summary);
    var body = el("div", "body");
    var cmd = el("pre", "cmd", typeof args === "string" ? args : JSON.stringify(args, null, 2));
    body.appendChild(cmd);
    var output = el("pre", "", "");
    output.dataset.role = "output";
    body.appendChild(output);
    details.appendChild(body);
    wrapEl().appendChild(details);
    state.toolEls[id] = { details: details, summary: summary, output: output, name: name };
    scrollDown();
    return details;
  }

  function finishToolCall(id, ok, output) {
    var entry = state.toolEls[id];
    if (!entry) {
      entry = { details: addToolCall(id, "tool", {}), summary: null, output: null, name: "tool" };
      entry.summary = entry.details.querySelector("summary");
      entry.output = entry.details.querySelector("pre[data-role=output]");
    }
    entry.details.dataset.ok = ok ? "true" : "false";
    entry.summary.textContent = "tool · " + entry.name + " · " + (ok ? "done" : "failed");
    entry.output.textContent = output;
    if (!ok) entry.details.open = true;
    scrollDown();
  }

  function renderSessions() {
    var list = $("sessions");
    list.textContent = "";
    state.sessions.forEach(function (session) {
      var button = el("button", "session" + (state.session && state.session.id === session.id ? " active" : ""));
      button.type = "button";
      button.appendChild(el("span", "label", session.title || "Untitled session"));
      button.appendChild(el("span", "when", relative(session.updated_at)));
      var del = el("button", "del", "×");
      del.type = "button";
      del.title = "Delete session";
      del.addEventListener("click", function (event) {
        event.stopPropagation();
        if (!confirm("Delete this session and its messages?")) return;
        api("/api/sessions/" + encodeURIComponent(session.id), { method: "DELETE" }).then(function () {
          if (state.session && state.session.id === session.id) {
            state.session = null;
            $("title").textContent = "Hans";
            showEmpty();
          }
          return loadSessions();
        }).catch(showError);
      });
      button.appendChild(del);
      button.addEventListener("click", function () { openSession(session.id); });
      list.appendChild(button);
    });
  }

  function loadSessions() {
    return api("/api/sessions").then(function (result) {
      state.sessions = result.data || [];
      renderSessions();
    }).catch(showError);
  }

  function showError(error) {
    addMessage("error", error && error.message ? error.message : String(error));
    setStatus("");
  }

  function showEmpty() {
    clearMessages();
    var wrap = wrapEl();
    var box = el("div", "empty");
    box.appendChild(el("h2", "", "A private workspace per user"));
    box.appendChild(el("p", "", "Hans runs commands and edits files inside your own sandbox. Other users cannot see your sessions or files."));
    var hints = el("div", "hints");
    var lines = [
      "Try: list the files in the workspace and explain what is there.",
      "Try: write hello.py, run it, then fix any error.",
      "Commands run in your private workspace. Network access is disabled by design.",
      "Your browser may ask for the username and password from hans.json (HTTP Basic)."
    ];
    lines.forEach(function (line) { hints.appendChild(el("div", "", line)); });
    box.appendChild(hints);
    wrap.appendChild(box);
  }

  function renderStored(messages) {
    clearMessages();
    messages.forEach(function (message) {
      if (message.role === "user") {
        addMessage("user", message.content);
      } else if (message.role === "assistant") {
        if (message.content) addMessage("assistant", message.content);
        if (Array.isArray(message.tool_calls)) {
          message.tool_calls.forEach(function (call) {
            addToolCall(call.id, call.name, call.arguments || {});
          });
        }
      } else if (message.role === "tool") {
        finishToolCall(message.tool_call_id, !/^Error:/.test(message.content), message.content);
      }
    });
    scrollDown();
  }

  function openSession(id) {
    if (state.busy) return;
    return api("/api/sessions/" + encodeURIComponent(id)).then(function (session) {
      state.session = session;
      $("title").textContent = session.title || "Untitled session";
      renderSessions();
      renderStored(session.messages || []);
      inputEl.focus();
    }).catch(showError);
  }

  function newSession() {
    if (state.busy) return;
    api("/api/sessions", { method: "POST", body: {} }).then(function (session) {
      state.session = session;
      $("title").textContent = session.title || "New session";
      return loadSessions().then(function () {
        showEmpty();
        inputEl.focus();
      });
    }).catch(showError);
  }

  function handleEvent(event) {
    if (!event || typeof event !== "object") return;
    if (event.type === "assistant" && event.message && event.message.content) {
      addMessage("assistant", event.message.content);
    } else if (event.type === "tool_call") {
      addToolCall(event.id, event.name, event.arguments || {});
    } else if (event.type === "tool_result") {
      finishToolCall(event.id, event.ok !== false, event.output || "");
    } else if (event.type === "step") {
      setStatus("working · step " + event.step);
    } else if (event.type === "done") {
      setStatus("");
      state.busy = false;
      sendEl.disabled = false;
      loadSessions().then(function () {
        if (state.session) {
          return api("/api/sessions/" + encodeURIComponent(state.session.id)).then(function (session) {
            state.session = session;
            $("title").textContent = session.title || "Untitled session";
            renderSessions();
          });
        }
      }).catch(function () {});
    } else if (event.type === "error") {
      addMessage("error", event.message || "unknown error");
      setStatus("");
      state.busy = false;
      sendEl.disabled = false;
    }
  }

  function send(event) {
    event.preventDefault();
    if (state.busy) return;
    var text = inputEl.value.trim();
    if (!text) return;
    if (!state.session) {
      api("/api/sessions", { method: "POST", body: {} }).then(function (session) {
        state.session = session;
        $("title").textContent = session.title || "New session";
        return loadSessions();
      }).then(function () { submitText(text); }).catch(showError);
      return;
    }
    submitText(text);
  }

  function submitText(text) {
    var sessionID = state.session.id;
    inputEl.value = "";
    inputEl.style.height = "auto";
    addMessage("user", text);
    state.busy = true;
    sendEl.disabled = true;
    setStatus("working…");

    fetch("/api/sessions/" + encodeURIComponent(sessionID) + "/messages", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ content: text })
    }).then(function (response) {
      if (!response.ok) {
        return response.text().then(function (body) {
          var message = "HTTP " + response.status;
          try { message = JSON.parse(body).message || message; } catch (e) {}
          throw new Error(message);
        });
      }
      var reader = response.body.getReader();
      var decoder = new TextDecoder();
      var buffer = "";
      function pump() {
        return reader.read().then(function (result) {
          if (result.done) return;
          buffer += decoder.decode(result.value, { stream: true });
          var blocks = buffer.split("\n\n");
          buffer = blocks.pop();
          blocks.forEach(function (block) {
            block.split("\n").forEach(function (line) {
              if (line.indexOf("data:") !== 0) return;
              try { handleEvent(JSON.parse(line.slice(5).trim())); } catch (e) {}
            });
          });
          return pump();
        });
      }
      return pump();
    }).catch(function (error) {
      showError(error);
      state.busy = false;
      sendEl.disabled = false;
    });
  }

  inputEl.addEventListener("keydown", function (event) {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      send(event);
    }
  });
  inputEl.addEventListener("input", function () {
    inputEl.style.height = "auto";
    inputEl.style.height = Math.min(inputEl.scrollHeight, 210) + "px";
  });
  $("new").addEventListener("click", newSession);
  $("composer").addEventListener("submit", send);

  api("/api/me").then(function (me) {
    state.me = me;
    $("user").textContent = me.username + " · " + me.role;
    $("version").textContent = "v" + me.version;
    var sandboxText = "sandbox: " + me.sandbox;
    if (me.sandbox === "local") sandboxText += " (no kernel isolation)";
    $("sandbox").textContent = sandboxText;
    $("sandbox").title = me.sandbox === "landlock"
      ? "Every command runs with a private UID, Landlock filesystem rules and a seccomp filter. No network, no access to other users' workspaces."
      : "Filesystem-only fallback: separate directories per user, but no kernel isolation.";
    return loadSessions();
  }).then(function () {
    if (state.sessions.length > 0) return openSession(state.sessions[0].id);
    showEmpty();
  }).catch(function (error) {
    showError(error);
  });
})();
</script>
</body>
</html>
`
