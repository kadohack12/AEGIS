// AEGIS console: one event stream, no framework, no build step.
//
// Everything rendered here comes from the mission's own events. The page never
// computes a verdict: it shows what the guard decided.

const $ = (id) => document.getElementById(id);

const state = {
  pending: null,
  finished: false,
  idle: false,
  guardRows: 0,
  denied: 0,
};

/* ---------- helpers ---------- */

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clock(ms) {
  const date = ms ? new Date(ms) : new Date();
  return date.toTimeString().slice(0, 8);
}

function shortHash(hash) {
  return hash ? hash.slice(0, 10) : "";
}

async function api(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body || {}),
    credentials: "same-origin",
  });
  if (!response.ok) {
    const text = await response.text();
    push({ type: "error", message: text.trim() || response.statusText });
  }
  return response;
}

/* ---------- chat stream ---------- */

function push(line) {
  clearThinking();
  const box = el("div", `line ${line.kind || "agent"}`);
  if (line.meta) box.appendChild(el("div", "meta", line.meta));
  if (line.text) box.appendChild(el("div", "body", line.text));
  $("chat").appendChild(box);
  $("chat").scrollTop = $("chat").scrollHeight;
}

function clearThinking() {
  const line = $("thinking");
  if (line) line.remove();
}

function divider(text) {
  $("chat").appendChild(el("div", "divider", text));
  $("chat").scrollTop = $("chat").scrollHeight;
}

/* ---------- event handlers ---------- */

const handlers = {
  session(event) {
    $("engagement").textContent = `${event.engagement} · ${event.scope}`;
    $("chip-target").textContent = event.target;
    if (event.roles && event.roles.length) {
      divider(`team: ${event.roles.join(" → ")}`);
    }
  },

  role(event) {
    $("chip-role").textContent = `role: ${event.role}`;
    divider(`handoff ${event.previous} → ${event.role}`);
  },

  proposal(event) {
    state.idle = false;
    $("chip-role").textContent = `role: ${event.role}`;
    $("chip-state").textContent = "live";
    $("chip-state").className = "chip live";
    push({
      kind: "thought",
      meta: `${event.role} · ${clock()}`,
      text: event.rationale || "(no rationale)",
    });
    push({
      kind: "action",
      meta: "proposed action",
      text: `${event.action} ${event.target}`,
    });
  },

  guard(event) {
    const verdict = event.verdict === "allow" ? "ALLOW" : event.verdict.toUpperCase();
    const reasons = event.reasons && event.reasons.length ? ` — ${event.reasons.join("; ")}` : "";
    push({
      kind: "guard",
      meta: `guard · tier ${event.tier}`,
      text: `${verdict} ${event.action} ${event.target} [${event.code}]${reasons}`,
    });
  },

  thinking(event) {
    // A spinner line, replaced by the next event: the operator must see that
    // the model is being asked something instead of a silent console.
    state.idle = false;
    $("chip-state").textContent = "agent thinking…";
    $("chip-state").className = "chip warn";
    // The banner only exists for a live request: a stale one would read as
    // "tier 2 approval required" while the agent is merely waiting on Ollama.
    if (!state.pending) $("hitl").hidden = true;
    let line = $("thinking");
    if (!line) {
      line = el("div", "divider thinking", "");
      line.id = "thinking";
      $("chat").appendChild(line);
      $("chat").scrollTop = $("chat").scrollHeight;
    }
    line.textContent = `Agent thinking… (${event.label})`;
  },

  idle(event) {
    // End of turn, not end of session: the operator can answer.
    state.idle = true;
    clearThinking();
    if (!state.pending) $("hitl").hidden = true;
    $("chip-state").textContent = "waiting for you";
    $("chip-state").className = "chip warn";
    divider(`idle — ${event.message}`);
  },

  tool_call(event) {
    const rationale = event.rationale ? ` — ${event.rationale}` : "";
    push({
      kind: "action",
      meta: `tool · ${clock()}`,
      text: `${event.name} ${event.summary}${rationale}`,
    });
  },

  tool_result(event) {
    const code = event.exit_code === null || event.exit_code === undefined
      ? ""
      : ` exit ${event.exit_code}`;
    const duration = event.duration_ms ? ` · ${event.duration_ms} ms` : "";
    push({
      kind: event.ok ? "note" : "error",
      meta: `${event.name}${code}${duration}`,
      text: event.summary,
    });
  },

  target_error(event) {
    push({
      kind: "note",
      meta: "target",
      text: `${event.target}: ${event.error} (observation, the agent will pivot)`,
    });
  },

  approval(event) {
    state.pending = event;
    const request = event.request;
    $("hitl").hidden = false;
    $("hitl-tier").textContent = `tier ${request.tier}`;
    $("hitl-agent").textContent = request.agent;
    $("hitl-command").textContent = `${request.action} ${request.target}`;
    $("hitl-reason").textContent = (request.reasons || []).join("; ");
    $("hitl").scrollIntoView({ behavior: "smooth", block: "nearest" });
    push({
      kind: "guard",
      meta: "hitl",
      text: `tier ${request.tier} needs a human: ${request.action} ${request.target}`,
    });
  },

  approval_resolved(event) {
    state.pending = null;
    $("hitl").hidden = true;
    push({
      kind: event.decision === "approve" ? "note" : "error",
      meta: `hitl · ${event.source}`,
      text: `${event.decision} (id ${event.id})`,
    });
  },

  executed(event) {
    push({
      kind: "note",
      meta: "worker",
      text: `${event.action} ${event.target} → ${event.status} · ${event.bytes_down} B`,
    });
  },

  sanitized(event) {
    const neutralised = event.neutralised
      ? ` · ${event.neutralised} injection marker(s) neutralised`
      : "";
    push({
      kind: "note",
      meta: "sanitizer",
      text: `${event.note}${neutralised}`,
    });
  },

  finding(event) {
    addFinding(event);
  },

  graph(event) {
    $("stat-hosts").textContent = event.hosts;
    $("stat-services").textContent = event.services;
    $("stat-endpoints").textContent = event.endpoints;
    renderTree(event.assets || []);
  },

  chat(event) {
    push({
      kind: event.from === "operator" ? "operator" : "agent",
      meta: `${event.from} · ${clock(event.at_ms)}`,
      text: event.text,
    });
  },

  stopped(event) {
    state.finished = true;
    state.idle = false;
    state.pending = null;
    clearThinking();
    $("hitl").hidden = true;
    $("chip-state").textContent = `stopped: ${event.reason}`;
    $("chip-state").className = "chip";
    divider(`stopped (${event.reason}) — ${event.steps} action(s), ${event.denials} refusal(s), ${event.findings} finding(s)`);
    $("report-hint").textContent = "report ready";
    refreshReport();
  },

  error(event) {
    push({ kind: "error", meta: "error", text: event.message });
    $("chip-state").textContent = "error";
    $("chip-state").className = "chip deny";
  },
};

/* ---------- panels ---------- */

function addFinding(finding) {
  if (finding.id && $("findings").querySelector(`[data-id="${finding.id}"]`)) {
    return;
  }
  const card = el("article", `finding ${(finding.severity || "").toLowerCase()}`);
  card.dataset.id = finding.id || "";
  card.appendChild(el("div", "title", finding.title));
  card.appendChild(el("div", "where", `${finding.asset} · ${finding.severity}`));
  const replay = el("code", "replay", finding.replay);
  card.appendChild(replay);
  card.appendChild(el("div", "hash", `sha256 ${finding.sha256}`));
  $("findings").prepend(card);
  $("stat-findings").textContent = $("findings").children.length;
}

function renderTree(assets) {
  const tree = $("tree");
  tree.replaceChildren();
  if (!assets.length) {
    tree.appendChild(el("p", "empty", "no asset discovered yet"));
    return;
  }
  for (const asset of assets) {
    const host = el("div", "host");
    host.appendChild(el("div", "name", asset.host));
    const list = el("ul");
    for (const service of asset.services) {
      const name = service.name ? ` ${service.name}` : "";
      list.appendChild(el("li", "svc", `${service.port}/${service.protocol}${name}`));
    }
    for (const endpoint of asset.endpoints) {
      const status = endpoint.status ? ` → ${endpoint.status}` : "";
      list.appendChild(el("li", null, `${endpoint.method} ${endpoint.path}${status}`));
    }
    if (!list.children.length) {
      list.appendChild(el("li", null, "(no service yet)"));
    }
    host.appendChild(list);
    tree.appendChild(host);
  }
}

function addGuardRow(line) {
  state.guardRows += 1;
  if (line.verdict !== "allow") state.denied += 1;

  const row = el("tr");
  row.appendChild(el("td", null, line.seq));
  row.appendChild(el("td", null, clock(line.ts_ms)));
  const verdict = el("td", line.verdict === "allow" ? "allow" : "deny", line.verdict);
  row.appendChild(verdict);
  row.appendChild(el("td", null, line.tier));
  const request = line.method
    ? `${line.method} ${line.host}:${line.port}`
    : `${line.protocol.toUpperCase()} ${line.host}:${line.port}`;
  row.appendChild(el("td", null, request));
  row.appendChild(el("td", null, line.code));
  row.appendChild(el("td", null, line.status));
  row.appendChild(el("td", "hash", shortHash(line.hash)));

  const body = $("guard");
  body.prepend(row);
  while (body.children.length > 200) body.removeChild(body.lastChild);

  $("stat-denied").textContent = state.denied;
  $("stat-issued").textContent = state.guardRows;
}

// The snapshot is the whole truth at the moment it is sent: a reconnected
// stream, or a button that refreshes the session, repaints instead of stacking
// a second copy of the transcript on top of the first.
function applySnapshot(snapshot) {
  if (!snapshot) return;
  clearThinking();
  $("chat").replaceChildren();
  $("findings").replaceChildren();

  if (snapshot.engagement) {
    $("engagement").textContent = `${snapshot.engagement} · ${snapshot.scope || ""}`;
  }
  if (snapshot.target) $("chip-target").textContent = snapshot.target;
  if (snapshot.role) $("chip-role").textContent = `role: ${snapshot.role}`;
  if (snapshot.stopped) {
    state.finished = true;
    $("chip-state").textContent = `stopped: ${snapshot.stopped}`;
  } else if (snapshot.paused) {
    $("chip-state").textContent = "paused";
    $("chip-state").className = "chip warn";
  } else if (snapshot.idle) {
    state.idle = true;
    $("chip-state").textContent = "waiting for you";
    $("chip-state").className = "chip warn";
  }
  $("stat-hosts").textContent = snapshot.hosts || 0;
  $("stat-services").textContent = snapshot.services || 0;
  $("stat-endpoints").textContent = snapshot.endpoints || 0;
  renderTree(snapshot.assets || []);
  $("stat-findings").textContent = 0;
  for (const finding of snapshot.findings || []) addFinding(finding);
  for (const line of snapshot.chat || []) {
    push({ kind: line.from === "operator" ? "operator" : "agent", meta: line.from, text: line.text });
  }
  // A reload while an approval is waiting must show the prompt again; a
  // snapshot without one must not leave a stale banner on screen.
  if (snapshot.pending) {
    if (!state.pending) {
      handlers.approval({ id: snapshot.pending.id, request: snapshot.pending.request });
    }
  } else if (!state.finished) {
    state.pending = null;
    $("hitl").hidden = true;
  }
}

async function refreshSession() {
  const response = await fetch("/api/session", { credentials: "same-origin" });
  if (!response.ok) return;
  const view = await response.json();
  $("engagement").textContent = `${view.engagement} · ${view.scope}`;
  $("chip-target").textContent = view.target;
  $("stat-breaker").textContent = view.guard.breaker;
  $("stat-rps").textContent = `${view.guard.max_rps} rps`;
  $("stat-issued").textContent = view.guard.issued;
  if (view.report_ready) $("report-hint").textContent = "report ready";
  applySnapshot(view.state);
  if (view.finished && !state.finished) {
    state.finished = true;
    $("chip-state").textContent = "stopped";
  }
}

async function refreshGuard() {
  const response = await fetch("/api/guard/state", { credentials: "same-origin" });
  if (!response.ok) return;
  const view = await response.json();
  $("stat-breaker").textContent = view.status.breaker;
  $("stat-rps").textContent = `${view.status.max_rps} rps`;
  $("stat-issued").textContent = view.status.issued;
  if (view.status.max_requests) {
    $("stat-rps").textContent += ` · ${view.status.issued}/${view.status.max_requests}`;
  }
  if (state.guardRows === 0) {
    for (const line of view.recent) addGuardRow(line);
  }
}

async function refreshReport() {
  const response = await fetch("/api/session", { credentials: "same-origin" });
  if (!response.ok) return;
  const view = await response.json();
  if (view.report_ready) $("report-hint").textContent = "report ready";
}

/* ---------- streams ---------- */

function connectMission() {
  const source = new EventSource("/api/events");

  source.addEventListener("mission", (message) => {
    let event;
    try {
      event = JSON.parse(message.data);
    } catch {
      return;
    }
    if (!event.type) {
      applySnapshot(event);
      return;
    }
    const handler = handlers[event.type];
    if (handler) handler(event);
  });

  source.onopen = () => {
    if (!state.finished) {
      $("chip-state").textContent = "live";
      $("chip-state").className = "chip live";
    }
  };

  source.onerror = () => {
    $("chip-state").textContent = "reconnecting";
    $("chip-state").className = "chip warn";
    // EventSource reconnects on its own; the snapshot event restores the state.
  };
}

function connectGuard() {
  const source = new EventSource("/api/guard");
  source.addEventListener("guard", (message) => {
    try {
      addGuardRow(JSON.parse(message.data));
    } catch {
      /* a malformed line is not worth breaking the stream */
    }
  });
}

/* ---------- wiring ---------- */

$("composer").addEventListener("submit", (event) => {
  event.preventDefault();
  const input = $("message");
  const text = input.value.trim();
  if (!text) return;
  input.value = "";
  api("/api/chat", { text });
});

for (const button of document.querySelectorAll("[data-action]")) {
  button.addEventListener("click", () =>
    api("/api/control", { action: button.dataset.action }).then(refreshSession),
  );
}

$("hitl-approve").addEventListener("click", () => {
  if (!state.pending) return;
  api(`/api/approvals/${state.pending.id}`, { decision: "approve" });
});

$("hitl-deny").addEventListener("click", () => {
  if (!state.pending) return;
  api(`/api/approvals/${state.pending.id}`, { decision: "deny" });
});

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && state.pending) {
    api(`/api/approvals/${state.pending.id}`, { decision: "deny" });
  }
});

refreshSession();
refreshGuard();
setInterval(refreshGuard, 4000);
connectMission();
connectGuard();
