// Administration > Nessus: connection settings for the on-demand Nessus Professional scans and the recent runs. Superuser only
// (the server enforces it). The password is write-only: a blank box keeps the stored one. Everything from the server is textContent.
import { api, badge, button, el, field, shortDate, table, text, toast } from "/staticfiles/cve/ui.js";

const A = "/cve/api/settings/nessus";

function statusLine(s) {
  const st = s.state || {};
  const line = el("div", "note");
  if (st.checked_at) {
    if (st.ok) {
      const parts = [`Last test ${shortDate(st.checked_at)}: connected`];
      if (st.version) parts.push(`Nessus ${st.version}`);
      if (st.license_name) parts.push(st.license_name);
      if (st.template_found === false) parts.push("warning: the configured template was not found in Nessus");
      if (st.policy_found === false) parts.push("warning: the chosen policy was not found in Nessus");
      line.append(badge("Connected", "success"), " ", parts.join(" · "));
    } else {
      line.append(badge("Connection failed", "fire"), " ", st.error || "unknown error");
    }
  } else line.append("No connection test has been run yet.");
  return line;
}

function settingsCard(data, redraw) {
  const s = data.settings;
  const card = el("div", "card");
  const head = el("div", "host-assess-head");
  head.append(el("h2", "", "Nessus Professional"), badge(s.enabled ? "On" : "Off", s.enabled ? "success" : "queued"));
  card.append(head);
  card.append(el("p", "note", "Nessus Professional blocks its API-key scan endpoints; cvENGINE uses the same session API as the Nessus web interface (POST /session with the X-API-Token header). A scan is created and launched only when a person asks for one from a host's Manage tab; its .nessus report is imported as findings and CVE evidence."));
  card.append(statusLine(s));

  const url = text(s.base_url || "", { type: "url", placeholder: "https://nessus.example:8834", autocomplete: "off" });
  const user = text(s.username || "", { autocomplete: "username" });
  const pass = text("", { type: "password", placeholder: s.password_set ? "Saved - leave blank to keep it" : "Password", autocomplete: "new-password" });
  const verify = el("input", "", null, { type: "checkbox" });
  verify.checked = !!s.verify_tls;
  const token = text(s.ui_api_token || "", { placeholder: "UI X-API-Token (from nessus6.js)" });
  const template = text(s.template_uuid || "", { placeholder: "Template UUID (Basic Network Scan default)" });
  const folder = text(String(s.folder_id ?? 3), { type: "number", min: "1" });
  const policy = el("select");
  const known = ((s.state || {}).policies || []).slice();
  if (s.policy_id && !known.some((p) => p.id === s.policy_id)) known.unshift({ id: s.policy_id, name: s.policy_name || `Policy #${s.policy_id}` });
  policy.append(el("option", "", "None - use the template above", { value: "" }));
  for (const p of known) policy.append(el("option", "", `${p.name || "Untitled"} (#${p.id})`, { value: String(p.id) }));
  policy.value = s.policy_id ? String(s.policy_id) : "";
  const hours = text(String(s.max_hours ?? 4), { type: "number", min: "1", max: "24" });
  const nameTemplate = text(s.scan_name_template || "cvENGINE - {project}", { placeholder: "cvENGINE - {project}" });
  const enabled = el("input", "", null, { type: "checkbox" });
  enabled.checked = !!s.enabled;
  const enabledLabel = el("label", "check");
  enabledLabel.append(enabled, document.createTextNode(" Enable on-demand Nessus scans"));
  const verifyLabel = el("label", "check");
  verifyLabel.append(verify, document.createTextNode(" Verify the Nessus TLS certificate"));

  const form = el("div", "form-grid");
  form.append(field("Nessus URL", url), field("Username", user), field("Password", pass), field("X-API-Token", token, "The value nessus6.js sends in the X-API-Token header. Change it only if the Nessus interface sends a different one."),
    field("Template UUID", template, "The Nessus scan template used for cvENGINE scans when no policy is chosen (default: Basic Network Scan)."),
    field("Policy", policy, "A saved Nessus policy (an Advanced Scan, say) to scan with instead of the template. Test the connection to load the list. The policy's own targets are never used."), field("Folder id", folder, "Nessus folder the temporary scan is created in (default 3, My Scans)."),
    field("Time budget (hours)", hours, "A scan still running after this is stopped and the results found so far are imported."), field("Scan name template", nameTemplate, "{project} and {slug} are replaced."));
  card.append(form, enabledLabel, verifyLabel);

  const actions = el("div", "actions");
  const save = button("Save settings", async () => {
    save.disabled = true;
    try {
      const body = {
        base_url: url.value.trim(), username: user.value.trim(), verify_tls: verify.checked,
        ui_api_token: token.value.trim(), template_uuid: template.value.trim(), folder_id: Number(folder.value || 3),
        policy_id: policy.value ? Number(policy.value) : null,
        policy_name: policy.value ? (known.find((p) => String(p.id) === policy.value) || {}).name || "" : "",
        max_hours: Number(hours.value || 4), scan_name_template: nameTemplate.value.trim(), enabled: enabled.checked,
      };
      if (pass.value) body.password = pass.value;
      await api("PUT", A, body);
      toast("Nessus settings saved");
      await redraw();
    } catch (err) {
      toast(err.message, true);
      save.disabled = false;
    }
  });
  const test = button("Test connection", async () => {
    test.disabled = true;
    try {
      const out = await api("POST", `${A}/test`, {});
      if (out.ok) toast("Nessus connection works");
      else toast(out.error || "Nessus connection failed", true);
      await redraw();
    } catch (err) {
      toast(err.message, true);
      test.disabled = false;
    }
  }, "btn ghost");
  actions.append(save, test);
  card.append(actions);
  return card;
}

function runsCard(data, redraw) {
  const card = el("div", "card");
  const head = el("div", "host-assess-head");
  head.append(el("h2", "", "Recent Nessus scans"));
  head.append(button("Refresh", redraw, "btn ghost sm"));
  card.append(head);
  const rows = data.runs || [];
  if (!rows.length) {
    card.append(el("p", "note", "No Nessus scan has been requested yet. Open a host's Manage tab and press Scan with Nessus."));
    return card;
  }
  const TONE = { done: "success", failed: "fire", stopped: "queued", queued: "queued", running: "smoke" };
  card.append(table([
    { label: "Run", render: (r) => `#${r.id}` },
    { label: "Project", render: (r) => r.project_name || r.project },
    { label: "Hosts", cls: "full", render: (r) => (r.hosts || []).join(", ") },
    { label: "Status", render: (r) => {
        const b = badge(r.status, TONE[r.status] || "");
        if (r.status === "running" && r.progress) b.title = `${r.progress}%`;
        return b;
      } },
    { label: "Findings", render: (r) => r.status === "done" ? `${(r.summary || {}).findings || 0} (${(r.summary || {}).evidence || 0} CVE matches)` : "" },
    { label: "Started", render: (r) => shortDate(r.started_at || r.created_at) },
    { label: "Error", cls: "full", render: (r) => r.error || "" },
    { label: "", render: (r) => {
        if (!["queued", "running"].includes(r.status)) return "";
        const stop = el("button", "btn ghost sm", "Stop", { type: "button" });
        stop.onclick = async () => {
          stop.disabled = true;
          try { await api("POST", `${A}/runs/${r.id}/stop`, {}); toast("Scan stopped"); await redraw(); }
          catch (err) { toast(err.message, true); stop.disabled = false; }
        };
        return stop;
      } },
  ], rows));
  return card;
}

export async function nessusPanel(mount) {
  const wrap = el("div", "nessus-panel");
  mount.append(wrap);
  let timer = null;
  let live = true;
  const draw = (data) => {
    live = false;
    if (timer) { clearTimeout(timer); timer = null; }
    wrap.textContent = "";
    wrap.append(settingsCard(data, redraw), runsCard(data, redraw));
    if (data.running) {
      live = true;
      timer = setTimeout(async () => {
        if (!live || !wrap.isConnected) return;
        try { draw(await api("GET", A)); } catch (_) { /* the next refresh tries again */ }
      }, 5000);
    }
  };
  const redraw = async () => draw(await api("GET", A));
  await redraw();
}
