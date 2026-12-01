// app.js - front-end logic for the AES File Locker website.
// Sends files to the Flask API with fetch() and shows the results.

const $ = (id) => document.getElementById(id);

// ---------------------------------------------------------------- tabs
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    $(tab.dataset.tab).classList.add("active");
  });
});

// ---------------------------------------------------------------- helpers
function toast(message, isError = false) {
  const t = $("toast");
  t.textContent = message;
  t.className = "toast show" + (isError ? " err" : "");
  clearTimeout(t._timer);
  t._timer = setTimeout(() => (t.className = "toast"), 3200);
}

function formatBytes(n) {
  n = Number(n);
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(2) + " MB";
}

function setLoading(btn, on) {
  btn.disabled = on;
  btn.classList.toggle("loading", on);
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// show / hide password buttons
document.querySelectorAll(".eye").forEach((btn) => {
  btn.addEventListener("click", () => {
    const input = $(btn.dataset.for);
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.textContent = show ? "hide" : "show";
  });
});

// drag-and-drop zones
function setupDrop(dropId, inputId, nameId) {
  const drop = $(dropId), input = $(inputId), name = $(nameId);
  const update = () => {
    const f = input.files[0];
    name.textContent = f ? `${f.name}  ·  ${formatBytes(f.size)}` : "";
    drop.classList.toggle("has-file", !!f);
  };
  input.addEventListener("change", update);
  ["dragenter", "dragover"].forEach((e) =>
    drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((e) =>
    drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (ev) => {
    if (ev.dataTransfer.files.length) { input.files = ev.dataTransfer.files; update(); }
  });
}
setupDrop("lock-drop", "lock-file", "lock-file-name");
setupDrop("unlock-drop", "unlock-file", "unlock-file-name");

// password strength meter (length + character variety)
$("lock-pw").addEventListener("input", (e) => {
  const pw = e.target.value;
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  const levels = [
    ["Very weak", "#e5484d"], ["Weak", "#f76b15"], ["Fair", "#f5a623"],
    ["Good", "#7cc243"], ["Strong", "#18a058"], ["Very strong", "#0e9184"],
  ];
  const [label, color] = pw ? levels[score] : ["Password strength", "transparent"];
  $("pw-meter").style.width = pw ? ((score + 1) / 6) * 100 + "%" : "0";
  $("pw-meter").style.background = color;
  $("pw-label").textContent = label;
});

// read a JSON error message from a failed response
async function readError(res) {
  try { return (await res.json()).error; } catch { return "Something went wrong (" + res.status + ")."; }
}

// ---------------------------------------------------------------- LOCK
$("lock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const file = $("lock-file").files[0];
  const pw = $("lock-pw").value, pw2 = $("lock-pw2").value;
  if (!file) return toast("Choose a file to lock first.", true);
  if (pw.length < 4) return toast("Password must be at least 4 characters.", true);
  if (pw !== pw2) return toast("Passwords do not match.", true);

  const form = new FormData();
  form.append("file", file);
  form.append("password", pw);

  const btn = $("lock-btn");
  setLoading(btn, true);
  try {
    const res = await fetch("/api/lock", { method: "POST", body: form });
    if (!res.ok) throw new Error(await readError(res));
    const blob = await res.blob();
    const h = (k) => res.headers.get(k);
    const url = URL.createObjectURL(blob);
    const outName = file.name + ".locked";

    $("lock-result").innerHTML = `
      <div class="status">
        <div class="badge ok">✓</div>
        <div><h3>File locked</h3><p>${escapeHtml(outName)}</p></div>
      </div>
      <dl class="kv">
        <dt>Algorithm</dt><dd>AES-256-GCM</dd>
        <dt>Key derivation</dt><dd>PBKDF2-HMAC-SHA256 · 200,000 rounds</dd>
        <dt>Original size</dt><dd>${formatBytes(h("X-Original-Size"))}</dd>
        <dt>Locked size</dt><dd>${formatBytes(h("X-Locked-Size"))}</dd>
        <dt>Time</dt><dd>${h("X-Time-Ms")} ms</dd>
        <dt>Salt (16 B)</dt><dd>${h("X-Salt")}</dd>
        <dt>Nonce (12 B)</dt><dd>${h("X-Nonce")}</dd>
        <dt>Auth tag (16 B)</dt><dd>${h("X-Tag")}</dd>
      </dl>
      <div class="hexbox"><small>First 48 bytes of ciphertext</small>${h("X-Preview").match(/.{1,2}/g).join(" ")}</div>
      <a class="btn primary" href="${url}" download="${escapeHtml(outName)}"><span>Download ${escapeHtml(outName)}</span></a>`;
    toast("File locked with AES-256.");
    $("lock-pw").value = ""; $("lock-pw2").value = "";
    $("lock-pw").dispatchEvent(new Event("input"));
  } catch (err) {
    toast(err.message, true);
  } finally {
    setLoading(btn, false);
  }
});

// ---------------------------------------------------------------- UNLOCK
$("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const file = $("unlock-file").files[0];
  const pw = $("unlock-pw").value;
  if (!file) return toast("Choose a .locked file first.", true);

  const form = new FormData();
  form.append("file", file);
  form.append("password", pw);

  const btn = $("unlock-btn");
  setLoading(btn, true);
  try {
    const res = await fetch("/api/unlock", { method: "POST", body: form });
    if (!res.ok) {
      const msg = await readError(res);
      $("unlock-result").innerHTML = `
        <div class="status">
          <div class="badge err">✕</div>
          <div><h3>Unlock failed</h3><p>${escapeHtml(msg)}</p></div>
        </div>
        <dl class="kv">
          <dt>File</dt><dd>${escapeHtml(file.name)}</dd>
          <dt>Reason</dt><dd>AES-GCM authentication tag did not match</dd>
          <dt>Result</dt><dd>No data was released</dd>
        </dl>`;
      throw new Error(msg);
    }
    const blob = await res.blob();
    const name = res.headers.get("X-Original-Name");
    const url = URL.createObjectURL(blob);
    $("unlock-result").innerHTML = `
      <div class="status">
        <div class="badge ok">✓</div>
        <div><h3>File unlocked</h3><p>${escapeHtml(name)}</p></div>
      </div>
      <dl class="kv">
        <dt>Restored file</dt><dd>${escapeHtml(name)}</dd>
        <dt>Size</dt><dd>${formatBytes(res.headers.get("X-Original-Size"))}</dd>
        <dt>Integrity</dt><dd>GCM tag verified ✓ (file is authentic and unchanged)</dd>
      </dl>
      <a class="btn primary" href="${url}" download="${escapeHtml(name)}"><span>Download ${escapeHtml(name)}</span></a>`;
    toast("File unlocked.");
    $("unlock-pw").value = "";
  } catch (err) {
    toast(err.message, true);
  } finally {
    setLoading(btn, false);
  }
});

// ---------------------------------------------------------------- ECB vs CBC
$("compare-file").addEventListener("change", (e) => {
  const f = e.target.files[0];
  $("compare-file-label").textContent = f ? f.name : "Choose your own image";
});

async function runCompare() {
  const form = new FormData();
  const f = $("compare-file").files[0];
  if (f) form.append("image", f);

  const btn = $("compare-btn");
  setLoading(btn, true);
  try {
    const res = await fetch("/api/compare", { method: "POST", body: form });
    if (!res.ok) throw new Error(await readError(res));
    const d = await res.json();
    $("img-original").innerHTML = `<img src="${d.original}" alt="original">`;
    $("img-ecb").innerHTML = `<img src="${d.ecb}" alt="ECB encrypted">`;
    $("img-cbc").innerHTML = `<img src="${d.cbc}" alt="CBC encrypted">`;
    const pct = (n) => ((n / d.total_blocks) * 100).toFixed(1) + "%";
    $("compare-stats").innerHTML = `
      <div class="stat"><b>${d.total_blocks.toLocaleString()}</b><span>16-byte blocks in a ${d.size} image</span></div>
      <div class="stat bad"><b>${d.ecb_repeated.toLocaleString()} (${pct(d.ecb_repeated)})</b><span>repeated ciphertext blocks in ECB</span></div>
      <div class="stat good"><b>${d.cbc_repeated.toLocaleString()} (${pct(d.cbc_repeated)})</b><span>repeated ciphertext blocks in CBC</span></div>`;
  } catch (err) {
    toast(err.message, true);
  } finally {
    setLoading(btn, false);
  }
}

$("compare-form").addEventListener("submit", (e) => { e.preventDefault(); runCompare(); });
