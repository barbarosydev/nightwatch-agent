/* Nightwatch local console: zero dependencies, strict CSP, text-node DOM only. */
(function () {
  "use strict";

  var state = {
    tab: "live",
    selectedId: "",
    data: null,
    report: null,
    presetsLoaded: false,
    codeDrafts: {},
    approvalMessages: {},
    lastApprovalsKey: "",
    lastAlertsKey: "",
    lastOutboxKey: "",
    lastDecisionsKey: ""
  };

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function laneClass(lane) {
    if (lane === "ASK") return "pill pill-ask";
    if (lane === "NEVER") return "pill pill-never";
    return "pill pill-auto";
  }

  // escalate and ignore pass policy in the AUTO lane, but a green "AUTO" next to
  // an escalation reads as "fixed". Show what actually happened instead.
  function laneBadge(r) {
    if (r.tool === "escalate") return el("span", "pill pill-never", "ESCALATED");
    if (r.tool === "ignore") return el("span", "pill pill-muted", "IGNORED");
    return el("span", laneClass(r.lane), r.lane);
  }

  function apiJSON(url, opts) {
    return fetch(url, opts).then(function (r) {
      return r.json().then(function (body) {
        if (!r.ok) throw new Error(body.error || ("HTTP " + r.status));
        return body;
      });
    });
  }

  /* ---------- Tabs ---------- */
  var tabs = document.querySelectorAll(".tab[data-tab]");
  function switchTab(name) {
    state.tab = name;
    tabs.forEach(function (b) {
      b.setAttribute("aria-selected", String(b.getAttribute("data-tab") === name));
    });
    ["live", "approvals", "reports", "sql"].forEach(function (v) {
      var panel = document.getElementById("view-" + v);
      if (panel) panel.hidden = v !== name;
    });
    if (name === "reports") loadReport();
    if (name === "sql" && !state.presetsLoaded) loadSQLPresets();
  }
  tabs.forEach(function (b) {
    b.addEventListener("click", function () { switchTab(b.getAttribute("data-tab")); });
  });

  /* ---------- Live rendering ---------- */
  function classifyLogLine(line) {
    if (/\b(ERROR|FATAL|CRIT|CRITICAL|ALERT|PANIC|FEHLER)\b/.test(line)) return "err";
    if (/\b(WARN|WARNING)\b|^CEF:/.test(line)) return "warn";
    return "";
  }

  function renderLogs(data) {
    var logsEl = document.getElementById("live-logs");
    logsEl.replaceChildren();
    var lines = data.log_lines || [];
    if (!lines.length) {
      logsEl.appendChild(el("div", "tiny", "Waiting for log lines…"));
    } else {
      lines.forEach(function (l) {
        logsEl.appendChild(el("div", "log-line " + classifyLogLine(l), l));
      });
      logsEl.scrollTop = logsEl.scrollHeight;
    }
  }

  function renderSimBar(data) {
    var simBar = document.getElementById("sim-bar");
    var simBtns = document.getElementById("sim-btns");
    if (!data.simulator_mode || !data.scenarios) return;

    simBar.hidden = false;
    if (simBtns.childElementCount === 0) {
      data.scenarios.forEach(function (sc) {
        var btn = el("button", "btn btn-sm btn-ghost", sc.label);
        btn.type = "button";
        btn.addEventListener("click", function () {
          apiJSON("/api/simulate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ scenario: sc.key })
          }).catch(function () {});
        });
        simBtns.appendChild(btn);
      });

      var pauseBtn = el("button", "btn btn-sm btn-ghost", "Pause random faults");
      pauseBtn.id = "btn-sim-pause";
      pauseBtn.type = "button";
      pauseBtn.addEventListener("click", function () {
        var nextPaused = !(state.data && state.data.simulator_paused);
        apiJSON("/api/simulate/pause", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ paused: nextPaused })
        }).then(function () { refreshState(true); }).catch(function () {});
      });
      simBtns.appendChild(pauseBtn);
    }

    var pBtn = document.getElementById("btn-sim-pause");
    if (pBtn) {
      pBtn.textContent = data.simulator_paused ? "Resume random faults" : "Pause random faults";
      pBtn.className = data.simulator_paused ? "btn btn-sm btn-primary" : "btn btn-sm btn-ghost";
    }
  }

  function renderLive(data) {
    document.getElementById("meta-model").textContent = data.model || "local model";
    document.getElementById("meta-status").textContent = data.dry_run
      ? "dry-run"
      : (data.simulator_paused ? "paused" : "watching");

    renderSimBar(data);
    renderLogs(data);

    var decs = data.decisions || [];
    document.getElementById("dec-count").textContent = decs.length + " recorded";

    if (!state.selectedId && decs.length > 0) {
      state.selectedId = decs[0].record.incident_id;
    }
    var selected = decs.find(function (d) { return d.record.incident_id === state.selectedId; }) || decs[0];

    var decKey = state.selectedId + "|" + decs.map(function (d) {
      return d.record.incident_id + ":" + d.record.approval_status + ":" + d.record.execution_status;
    }).join(",");
    if (decKey === state.lastDecisionsKey) return;
    state.lastDecisionsKey = decKey;

    var listEl = document.getElementById("dec-list");
    listEl.replaceChildren();
    decs.forEach(function (d) {
      var r = d.record;
      var row = el("button", "dec-row" + (selected && selected.record.incident_id === r.incident_id ? " active" : ""));
      row.type = "button";
      var left = el("div", "row");
      left.appendChild(laneBadge(r));
      left.appendChild(el("span", "mono small", r.tool));
      left.appendChild(el("span", "tiny", r.station));
      row.appendChild(left);
      row.appendChild(el("span", "tiny mono", Math.round(r.latency_ms) + " ms"));
      row.addEventListener("click", function () {
        state.selectedId = r.incident_id;
        state.lastDecisionsKey = "";
        renderLive(data);
      });
      listEl.appendChild(row);
    });

    renderDecisionDetail(selected);
  }

  function renderDecisionDetail(dec) {
    var detail = document.getElementById("dec-detail");
    var meta = document.getElementById("dec-meta");
    if (!dec) {
      meta.textContent = "waiting for the first incident…";
      return;
    }
    var r = dec.record;
    meta.textContent = Math.round(r.latency_ms) + " ms · " + r.station + " · " + r.incident_id;
    detail.replaceChildren();

    var headRow = el("div", "row");
    headRow.appendChild(laneBadge(r));
    headRow.appendChild(el("span", "small", r.policy_reason));
    detail.appendChild(headRow);

    var jsonObj = { tool: r.tool, arguments: r.effective_args || {} };
    var pre = el("pre", "code-box", JSON.stringify(jsonObj, null, 2));
    detail.appendChild(pre);

    var ul = el("ul", "check-list");
    // The policy reason is already shown next to the lane badge above.
    (dec.checks || []).filter(function (c) { return c.indexOf("Policy ") !== 0; })
      .forEach(function (c) { ul.appendChild(el("li", "", c)); });
    detail.appendChild(ul);

    detail.appendChild(el("p", "small muted", r.effect));

    if (dec.page_text) {
      var box = el("div", "sms-box");
      box.appendChild(el("div", "tiny mono", "SMS · " + dec.page_text.length + " chars · no log text"));
      box.appendChild(el("div", "", dec.page_text));
      detail.appendChild(box);
    }
  }

  /* ---------- Approvals, Alerts & Outbox (focus-safe incremental updates) ---------- */
  function approvalsSignature(approvals) {
    return approvals.map(function (pa) {
      return [
        pa.incident_id,
        pa.status,
        pa.verify_request_id || "",
        pa.voice_sent ? "1" : "0",
        pa.vonage_configured ? "1" : "0",
        pa.local_fallback ? "1" : "0"
      ].join(":");
    }).join("|");
  }

  function alertsSignature(alerts) {
    return alerts.map(function (al) {
      return [al.incident_id, al.ref, al.voice_sent ? "1" : "0", al.voice_mode || ""].join(":");
    }).join("|");
  }

  function outboxSignature(ob) {
    var msgs = ob.messages || [];
    return [ob.queued, ob.sent, ob.suppressed, ob.deferred, msgs.length].join(":") + "|" +
      msgs.map(function (m) { return m.message_id + ":" + m.status; }).join(",");
  }

  function renderApprovals(data, force) {
    var approvals = data.approvals || [];
    var alerts = data.alerts || [];
    var badge = document.getElementById("approvals-badge");
    var totalPending = approvals.length + alerts.length;
    badge.hidden = totalPending === 0;
    badge.textContent = String(totalPending);

    // Only rebuild approval cards when the pending approvals structure actually changes,
    // so typing a 6-digit SMS code is never interrupted or cleared.
    var appSig = approvalsSignature(approvals);
    if (force || appSig !== state.lastApprovalsKey) {
      var activeEl = document.activeElement;
      var focusedIncId = activeEl && activeEl.getAttribute ? activeEl.getAttribute("data-code-for") : null;
      var selStart = focusedIncId && typeof activeEl.selectionStart === "number" ? activeEl.selectionStart : null;

      state.lastApprovalsKey = appSig;
      var appEl = document.getElementById("approvals-list");
      appEl.replaceChildren();
      if (!approvals.length) {
        appEl.appendChild(el("p", "muted small", "Nothing waiting for approval."));
      } else {
        approvals.forEach(function (pa) {
          var card = el("div", "item-card");
          var top = el("div", "row");
          top.appendChild(el("span", "pill pill-ask", "ASK · " + pa.ref));
          top.appendChild(el("strong", "mono small", pa.tool));
          top.appendChild(el("span", "tiny", pa.station));
          card.appendChild(top);
          card.appendChild(el("pre", "code-box", JSON.stringify(pa.arguments || {}, null, 2)));

          var actions = el("div", "row");
          var msg = el("span", "tiny", state.approvalMessages[pa.incident_id] || "");

          if (pa.vonage_configured) {
            var sendBtn = el("button", "btn btn-sm btn-ghost", pa.verify_request_id ? "Resend SMS code" : "Send SMS code (" + pa.masked_destination + ")");
            sendBtn.type = "button";
            sendBtn.addEventListener("click", function () {
              msg.textContent = "Sending SMS verification code…";
              apiJSON("/api/approvals/" + encodeURIComponent(pa.incident_id) + "/step-up", { method: "POST" })
                .then(function () {
                  state.approvalMessages[pa.incident_id] = "SMS code sent to " + pa.masked_destination + ". Enter the 6-digit code below.";
                  refreshState(true);
                })
                .catch(function (e) {
                  state.approvalMessages[pa.incident_id] = e.message;
                  msg.textContent = e.message;
                });
            });
            actions.appendChild(sendBtn);

            if (pa.verify_request_id) {
              var voiceBtn = el("button", "btn btn-sm btn-ghost", pa.voice_sent ? "Voice call sent" : "Call me instead");
              voiceBtn.type = "button";
              voiceBtn.addEventListener("click", function () {
                msg.textContent = "Requesting voice call fallback…";
                apiJSON("/api/approvals/" + encodeURIComponent(pa.incident_id) + "/voice", { method: "POST" })
                  .then(function () {
                    state.approvalMessages[pa.incident_id] = "Voice call triggered for " + pa.masked_destination + ".";
                    refreshState(true);
                  })
                  .catch(function (e) {
                    state.approvalMessages[pa.incident_id] = e.message;
                    msg.textContent = e.message;
                  });
              });
              actions.appendChild(voiceBtn);

              var input = el("input", "input-code");
              input.type = "text";
              input.placeholder = "6-digit";
              input.maxLength = 8;
              input.inputMode = "numeric";
              input.autocomplete = "one-time-code";
              input.setAttribute("data-code-for", pa.incident_id);
              input.value = state.codeDrafts[pa.incident_id] || "";
              input.addEventListener("input", function () {
                state.codeDrafts[pa.incident_id] = input.value;
              });

              var submitVerify = function () {
                var codeVal = (input.value || "").replace(/\s+/g, "").trim();
                if (!codeVal) {
                  msg.textContent = "Enter the 6-digit code first.";
                  input.focus();
                  return;
                }
                msg.textContent = "Verifying code…";
                apiJSON("/api/approvals/" + encodeURIComponent(pa.incident_id) + "/decide", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ action: "approve", code: codeVal })
                }).then(function () {
                  delete state.codeDrafts[pa.incident_id];
                  delete state.approvalMessages[pa.incident_id];
                  refreshState(true);
                }).catch(function (e) {
                  state.approvalMessages[pa.incident_id] = e.message;
                  msg.textContent = e.message;
                });
              };

              input.addEventListener("keydown", function (ev) {
                if (ev.key === "Enter") {
                  ev.preventDefault();
                  submitVerify();
                }
              });
              actions.appendChild(input);

              var verifyBtn = el("button", "btn btn-sm btn-primary", "Verify & Approve");
              verifyBtn.type = "button";
              verifyBtn.addEventListener("click", submitVerify);
              actions.appendChild(verifyBtn);
            }
          }

          if (!pa.vonage_configured || pa.local_fallback) {
            var localBtn = el("button", "btn btn-sm btn-ghost", pa.vonage_configured ? "Approve locally (fallback)" : "Approve");
            localBtn.type = "button";
            localBtn.addEventListener("click", function () {
              apiJSON("/api/approvals/" + encodeURIComponent(pa.incident_id) + "/decide", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ action: "approve" })
              }).then(function () {
                delete state.codeDrafts[pa.incident_id];
                delete state.approvalMessages[pa.incident_id];
                refreshState(true);
              }).catch(function (e) { msg.textContent = e.message; });
            });
            actions.appendChild(localBtn);
          }

          var denyBtn = el("button", "btn btn-sm btn-danger", "Deny");
          denyBtn.type = "button";
          denyBtn.addEventListener("click", function () {
            apiJSON("/api/approvals/" + encodeURIComponent(pa.incident_id) + "/decide", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ action: "reject" })
            }).then(function () {
              delete state.codeDrafts[pa.incident_id];
              delete state.approvalMessages[pa.incident_id];
              refreshState(true);
            }).catch(function (e) { msg.textContent = e.message; });
          });
          actions.appendChild(denyBtn);

          card.appendChild(actions);
          card.appendChild(msg);
          appEl.appendChild(card);
        });

        if (focusedIncId) {
          var restored = appEl.querySelector('input[data-code-for="' + focusedIncId + '"]');
          if (restored) {
            restored.focus();
            if (selStart !== null) {
              try { restored.setSelectionRange(selStart, selStart); } catch (_) {}
            }
          }
        }
      }
    }

    // Alerts: rebuild only when alert set changes; otherwise update countdown text in place.
    var alSig = alertsSignature(alerts);
    var alEl = document.getElementById("alerts-list");
    if (force || alSig !== state.lastAlertsKey) {
      state.lastAlertsKey = alSig;
      alEl.replaceChildren();
      if (!alerts.length) {
        alEl.appendChild(el("p", "muted small", "No unacknowledged critical alerts."));
      } else {
        alerts.forEach(function (al) {
          var card = el("div", "item-card");
          var top = el("div", "row");
          top.appendChild(el("span", "pill pill-never", al.kind.toUpperCase() + " · " + al.ref));
          var timerSpan = el("span", "tiny mono", al.voice_sent ? "voice triggered (" + al.voice_mode + ")" : "voice call in " + al.seconds_left + "s");
          timerSpan.setAttribute("data-alert-timer", al.ref);
          top.appendChild(timerSpan);
          card.appendChild(top);
          card.appendChild(el("div", "mono small", al.text));
          var ackBtn = el("button", "btn btn-sm btn-primary", "Acknowledge alert");
          ackBtn.type = "button";
          ackBtn.addEventListener("click", function () {
            apiJSON("/api/page/ack", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ ref: al.ref, channel: "local_console" })
            }).then(function () { refreshState(true); }).catch(function () {});
          });
          card.appendChild(ackBtn);
          alEl.appendChild(card);
        });
      }
    } else {
      alerts.forEach(function (al) {
        var t = alEl.querySelector('[data-alert-timer="' + al.ref + '"]');
        if (t) {
          t.textContent = al.voice_sent ? "voice triggered (" + al.voice_mode + ")" : "voice call in " + al.seconds_left + "s";
        }
      });
    }

    var ob = data.outbox || { messages: [] };
    var obSig = outboxSignature(ob);
    if (force || obSig !== state.lastOutboxKey) {
      state.lastOutboxKey = obSig;
      document.getElementById("outbox-stats").textContent =
        (ob.queued || 0) + " queued · " + (ob.sent || 0) + " sent · " + (ob.suppressed || 0) + " suppressed · " + (ob.deferred || 0) + " deferred";
      var obEl = document.getElementById("outbox-table");
      obEl.replaceChildren();
      if (!ob.messages || !ob.messages.length) {
        obEl.appendChild(el("p", "muted small", "No SMS or calls sent yet."));
      } else {
        obEl.appendChild(buildTable(["channel", "status", "kind", "text"], ob.messages));
      }
    }
  }

  document.getElementById("btn-flush").addEventListener("click", function () {
    apiJSON("/api/outbox/flush", { method: "POST" }).then(function () { refreshState(true); }).catch(function () {});
  });

  /* ---------- Reports ---------- */
  function loadReport() {
    apiJSON("/api/reports/summary?since=24h").then(function (rep) {
      state.report = rep;
      document.getElementById("kpi-total").textContent = String(rep.incidents || 0);
      document.getElementById("kpi-auto").textContent = String(rep.auto_handled || 0);
      document.getElementById("kpi-ask").textContent = String(rep.asked_human || 0);
      document.getElementById("kpi-esc").textContent = String(rep.escalated || 0);

      var bars = document.getElementById("report-bars");
      bars.replaceChildren();
      var byTool = rep.by_tool || [];
      var maxN = byTool.reduce(function (m, x) { return Math.max(m, x.count); }, 1);
      if (!byTool.length) {
        bars.appendChild(el("p", "muted small", "No decisions recorded in the last 24h."));
      } else {
        byTool.forEach(function (item) {
          var row = el("div", "bar-row");
          row.appendChild(el("span", "", item.tool));
          var prog = el("progress", "bar-progress" + (item.tool === "escalate" ? " never" : item.tool === "quarantine_upload" ? " ask" : ""));
          prog.max = maxN;
          prog.value = item.count;
          row.appendChild(prog);
          row.appendChild(el("span", "", String(item.count)));
          bars.appendChild(row);
        });
      }

      var ch = rep.chain || { ok: true, verified: 0, total: 0 };
      var chainEl = document.getElementById("report-chain");
      chainEl.className = "verified" + (ch.ok ? "" : " broken");
      chainEl.textContent = ch.ok
        ? "Audit chain verified · " + ch.verified + " of " + ch.total + " records" + (ch.first_date ? " intact since " + ch.first_date : "")
        : "Audit chain BROKEN at #" + ch.first_broken_at + " (" + ch.first_broken_id + "): " + ch.reason;

      var piiEl = document.getElementById("report-pii");
      piiEl.replaceChildren();
      var piiKeys = Object.keys(rep.pii_totals || {});
      if (!piiKeys.length) {
        piiEl.appendChild(el("span", "tiny", "No PII occurrences recorded yet."));
      } else {
        piiKeys.sort().forEach(function (k) {
          piiEl.appendChild(el("span", "pii-chip", k + ": " + rep.pii_totals[k]));
        });
      }
    }).catch(function () {});
  }
  document.getElementById("btn-refresh-report").addEventListener("click", loadReport);

  /* ---------- SQL ---------- */
  function loadSQLPresets() {
    state.presetsLoaded = true;
    apiJSON("/api/sql/presets").then(function (res) {
      var wrap = document.getElementById("sql-presets");
      wrap.replaceChildren();
      (res.presets || []).forEach(function (p) {
        var b = el("button", "btn btn-sm btn-ghost", p.title);
        b.type = "button";
        b.addEventListener("click", function () {
          document.getElementById("sql-input").value = p.sql;
          runSQL();
        });
        wrap.appendChild(b);
      });
    }).catch(function () {});
  }

  function runSQL() {
    var sql = document.getElementById("sql-input").value.trim();
    var status = document.getElementById("sql-status");
    var out = document.getElementById("sql-results");
    status.textContent = "running…";
    apiJSON("/api/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sql: sql })
    }).then(function (res) {
      var rows = res.rows || [];
      status.textContent = rows.length + " row(s) · " + (res.elapsed_ms || 0).toFixed(1) + " ms";
      out.replaceChildren();
      if (!rows.length) {
        out.appendChild(el("p", "muted small", "Query returned 0 rows."));
      } else {
        out.appendChild(buildTable(Object.keys(rows[0]), rows));
      }
    }).catch(function (err) {
      status.textContent = "Error: " + err.message;
      out.replaceChildren();
    });
  }
  document.getElementById("btn-run-sql").addEventListener("click", runSQL);

  function buildTable(cols, rows) {
    var tbl = el("table");
    var thead = el("thead");
    var tr = el("tr");
    cols.forEach(function (c) { tr.appendChild(el("th", "", c)); });
    thead.appendChild(tr);
    tbl.appendChild(thead);
    var tbody = el("tbody");
    rows.forEach(function (r) {
      var rowTr = el("tr");
      cols.forEach(function (c) {
        var val = r[c];
        if (val !== null && typeof val === "object") val = JSON.stringify(val);
        rowTr.appendChild(el("td", "", val === undefined || val === null ? "" : val));
      });
      tbody.appendChild(rowTr);
    });
    tbl.appendChild(tbody);
    return tbl;
  }

  /* ---------- Live Sync (SSE + fallback poll) ---------- */
  function refreshState(forceApprovals) {
    apiJSON("/api/state").then(function (data) {
      state.data = data;
      renderLive(data);
      renderApprovals(data, !!forceApprovals);
    }).catch(function () {});
  }

  refreshState(true);
  var noSSE = window.location.search.indexOf("nosse=1") !== -1;
  if (!noSSE && typeof EventSource !== "undefined") {
    var es = new EventSource("/api/events");
    es.addEventListener("update", function (ev) {
      if (ev.data === "log") {
        // Only update live log stream on ambient log lines; never disturb Approvals tab inputs.
        apiJSON("/api/state").then(function (data) {
          state.data = data;
          renderLogs(data);
        }).catch(function () {});
        return;
      }
      refreshState(false);
    });
  }
  if (!noSSE) {
    setInterval(function () {
      refreshState(false);
      if (state.tab === "reports") loadReport();
    }, 5000);
  }
})();
