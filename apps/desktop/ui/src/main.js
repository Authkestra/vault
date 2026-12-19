const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const rootInput = document.querySelector("#scan-roots");
const scanButton = document.querySelector("#scan-button");
const status = document.querySelector("#status");
const scanState = document.querySelector("#scan-state");
const findingsList = document.querySelector("#findings");
const findingCount = document.querySelector("#finding-count");
const findings = new Map();

await listen("scan-finding", ({ payload }) => {
  findings.set(payload.fingerprint, payload);
  renderFindings();
});

await listen("scan-complete", () => {
  scanButton.disabled = false;
  scanButton.innerHTML = 'Scan folders <span>→</span>';
  scanState.textContent = "Scan complete";
  status.textContent = `${findings.size} finding${findings.size === 1 ? "" : "s"} discovered.`;
});

scanButton.addEventListener("click", async () => {
  const roots = rootInput.value
    .split(",")
    .map((root) => root.trim())
    .filter(Boolean);
  if (!roots.length) {
    status.textContent = "Enter at least one folder to scan.";
    return;
  }
  findings.clear();
  renderFindings();
  scanButton.disabled = true;
  scanButton.textContent = "Scanning…";
  scanState.textContent = "Scanning selected folders";
  status.textContent = "Findings appear as they are discovered.";
  try {
    const home = await invoke("home_directory");
    await invoke("start_scan", { roots: roots.map((root) => expandHome(root, home)) });
  } catch (error) {
    scanButton.disabled = false;
    scanButton.innerHTML = 'Scan folders <span>→</span>';
    scanState.textContent = "Scan stopped";
    status.textContent = String(error);
  }
});

document.querySelector("#gitignore-fix").addEventListener("click", () =>
  runFix("fix_gitignore", "#gitignore-path"),
);
document.querySelector("#claude-fix").addEventListener("click", () =>
  runFix("harden_claude_settings", "#claude-path"),
);

async function runFix(command, selector) {
  const path = document.querySelector(selector).value.trim();
  if (!path) {
    status.textContent = "Enter a file path before applying a fix.";
    return;
  }
  try {
    const home = await invoke("home_directory");
    status.textContent = await invoke(command, { path: expandHome(path, home) });
  } catch (error) {
    status.textContent = String(error);
  }
}

function expandHome(path, home) {
  return path === "~" ? home : path.startsWith("~/") ? `${home}/${path.slice(2)}` : path;
}

function renderFindings() {
  findingCount.textContent = findings.size;
  if (!findings.size) {
    findingsList.innerHTML = '<div class="empty-state"><span class="empty-icon">⌕</span><p>Your selected folders will be checked for exposed credentials.</p></div>';
    return;
  }
  findingsList.replaceChildren();
  for (const finding of [...findings.values()].sort(sortFindings)) {
    const card = document.createElement("article");
    card.className = "finding-card";
    const severity = document.createElement("span");
    severity.className = `severity ${finding.severity}`;
    severity.textContent = finding.severity;
    const info = document.createElement("div");
    info.className = "finding-info";
    const title = document.createElement("strong");
    title.textContent = finding.key_name;
    const path = document.createElement("span");
    path.textContent = `${finding.path}${finding.line ? `:${finding.line}` : ""}`;
    const preview = document.createElement("code");
    preview.textContent = finding.masked_preview;
    const snooze = document.createElement("button");
    snooze.className = "text-button";
    snooze.textContent = finding.snoozed ? "Restore" : "Safe to ignore";
    snooze.addEventListener("click", async () => {
      const snoozed = !finding.snoozed;
      try {
        await invoke("snooze_finding", { fingerprint: finding.fingerprint, snoozed });
        finding.snoozed = snoozed;
        renderFindings();
      } catch (error) {
        status.textContent = String(error);
      }
    });
    info.append(title, path, preview);
    card.append(severity, info, snooze);
    findingsList.append(card);
  }
}

function sortFindings(a, b) {
  const order = { high: 0, medium: 1, low: 2 };
  return order[a.severity] - order[b.severity] || a.path.localeCompare(b.path);
}
