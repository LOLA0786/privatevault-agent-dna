/*
 * The report check page (ADR 0062): reads a dropped or chosen report
 * folder, runs PVCheck.checkFolder on it and shows what it found. Every
 * value from the folder reaches the page as text (textContent), never as
 * markup: a report folder is not trusted to write the page it is checked by.
 */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  let files = null;

  function el(tag, className, ...children) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : String(child));
    }
    return node;
  }

  const code = (text) => el("code", null, text);
  const short = (hash) => (typeof hash === "string" ? hash.slice(0, 12) : "");
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const value = (map, key) => (map instanceof Map && map.has(key) ? map.get(key) : null);
  const text = (v) => (v === null || v === undefined ? "" : typeof v === "string" ? v : String(v));

  // ---- reading the folder ------------------------------------------------

  async function readEntry(entry, prefix, out) {
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
      out.set(prefix + entry.name, new Uint8Array(await file.arrayBuffer()));
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      for (;;) {
        const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
        if (!batch.length) break;
        for (const child of batch) await readEntry(child, `${prefix}${entry.name}/`, out);
      }
    }
  }

  async function dropped(items) {
    const out = new Map();
    const entries = [...items].map((item) => item.webkitGetAsEntry && item.webkitGetAsEntry()).filter(Boolean);
    for (const entry of entries) await readEntry(entry, "", out);
    return out;
  }

  async function chosen(list) {
    const out = new Map();
    for (const file of list) out.set(file.webkitRelativePath || file.name, new Uint8Array(await file.arrayBuffer()));
    return out;
  }

  function check() {
    if (!files) return;
    $("busy").hidden = false;
    $("result").replaceChildren();
    setTimeout(() => {
      try {
        render(PVCheck.checkFolder(files, { decisionKey: $("decision-key").value, issuerKey: $("issuer-key").value }));
      } catch (exc) {
        $("result").replaceChildren(verdict(false, "This folder could not be checked.", `The page stopped: ${exc.message}`));
      }
      $("busy").hidden = true;
      $("again").hidden = false;
    }, 20);
  }

  // ---- what it found -----------------------------------------------------

  function listState(checked) {
    if (!checked) return "not checked: no usable trust file";
    switch (checked.code) {
      case "MCP_ALLOWLIST_OK":
        return "in force, and signed by a trusted issuer";
      case "MCP_ALLOWLIST_EXPIRED":
      case "MCP_ALLOWLIST_NOT_YET_VALID":
        return checked.problem;
      case "MCP_ALLOWLIST_SIGNATURE":
        return `its signature does not check: ${checked.problem}`;
      default:
        return `not a valid allowlist: ${checked.problem}`;
    }
  }

  function verdict(good, heading, line) {
    return el("div", `verdict ${good ? "good" : "bad"}`, el("h2", null, heading), el("p", "sans", line));
  }

  function table(headings, rows) {
    const head = el("tr", null, ...headings.map((h) => el("th", null, h)));
    return el("table", null, el("thead", null, head), el("tbody", null, ...rows));
  }

  function row(...cells) {
    return el("tr", null, ...cells.map((c) => (c instanceof Node && c.tagName === "TD" ? c : el("td", null, c))));
  }

  function render(r) {
    const out = $("result");
    out.replaceChildren();
    if (r.fatal) {
      out.append(verdict(false, "This folder cannot be checked.", r.fatal));
      return;
    }
    const verified = r.ledgers.filter((l) => l.verdict === "PASS").length;
    const allowed = r.launches.filter((l) => l.decision === "allow").length;
    const keySource = r.key.given ? "the decision key you entered" : "the decision key in the folder";
    const ledgerLine = r.ledgers.length
      ? `${verified} of ${plural(r.ledgers.length, "ledger", "ledgers")} verify with ${keySource}; ` +
        `${plural(r.launches.length, "launch", "launches")} read from the signed records`
      : "No launch was recorded, so there is no ledger to verify";
    out.append(
      verdict(
        r.ok,
        r.ok ? "This report checks out." : "This report does not check out.",
        ledgerLine +
          (r.problems.length ? `; ${plural(r.problems.length, "problem", "problems")}:` : ", and the report's own files agree with them."),
      ),
    );
    if (r.problems.length) {
      out.append(el("ul", "problems sans", ...r.problems.map((p) => el("li", null, code(p.where), ` ${p.what}`))));
    }
    out.append(
      el(
        "div",
        "facts",
        el("div", "fact", el("b", null, `${verified} of ${r.ledgers.length}`), el("span", null, "ledgers verified")),
        el("div", "fact", el("b", null, allowed), el("span", null, `${allowed === 1 ? "launch" : "launches"} allowed`)),
        el("div", "fact", el("b", null, r.launches.length - allowed), el("span", null, `${r.launches.length - allowed === 1 ? "launch" : "launches"} refused`)),
      ),
    );
    out.append(...ledgers(r), ...allowlist(r), ...launches(r), ...listings(r), ...keys(r), ...limits());
  }

  const fileName = (path) => text(path).split("/").pop();
  // as the report page shows them: each full digest cut to 12 hex
  const digests = (line) => text(line).replace(/sha256:([0-9a-f]{12})[0-9a-f]{52}/g, "sha256:$1\u2026");

  function ledgers(r) {
    const said = (l) => {
      const passed = value(l.reported, "passed");
      return passed === true ? "PASS" : passed === false ? "FAIL" : "not run";
    };
    const rows = r.ledgers.map((l) =>
      row(
        el("td", null, el("b", null, l.server), el("div", "muted", code(fileName(l.file)))),
        text(value(l.reported, "records") ?? ""),
        el("td", null, el("span", `status ${l.verdict === "PASS" ? "allow" : "refuse"}`, l.verdict || "not run")),
        said(l),
      ),
    );
    const outputs = r.ledgers.map((l) => {
      const output = (l.output || "") + (l.stopped ? `[the verifier stops here: ${l.stopped}]` : "") + (l.notRun || "");
      return el("details", "output", el("summary", null, `Verifier output for ${l.server}`), el("pre", null, output));
    });
    return [
      el("h2", null, "Signed ledgers"),
      el(
        "p",
        null,
        "Each server's ledger, checked here as ",
        code("verify_records.py RECORDS --envelopes ENVELOPES --trusted-key KEY"),
        " checks it: every record's hash, its chain and its signature. The output below each is that script's, line for line.",
      ),
      table(["Ledger", "Records", "This check", "The report says"], rows),
      ...outputs,
    ];
  }

  function allowlist(r) {
    const main = r.allowlist;
    const parts = [el("h2", null, "Allowlist")];
    if (!main || main.missing || main.unreadable) {
      parts.push(el("p", null, main && main.unreadable ? `evidence/allowlist.json cannot be read: ${main.unreadable}` : "evidence/allowlist.json is not in the folder."));
      return parts;
    }
    const doc = main.doc;
    const signature = value(doc, "signature");
    const algorithm = text(value(signature, "algorithm"));
    const hybrid = algorithm === "Ed25519+ML-DSA-65";
    const signer = (r.trust || []).find((issuer) => issuer.public_key === value(signature, "public_key"));
    parts.push(
      el(
        "dl",
        "list",
        el("dt", null, "List"), el("dd", null, `${text(value(doc, "allowlist_id"))}, revision ${text(value(doc, "revision"))}`),
        el("dt", null, "Issuer"), el("dd", null, text(value(doc, "issuer"))),
        el("dt", null, "Signature"), el("dd", null, algorithm || "none",
          hybrid ? (signer && signer.pq_key_id ? ", both halves checked against the trust file's pinned ML-DSA key" : ", ML-DSA key not pinned in the trust file") : ""),
        el("dt", null, "In force"), el("dd", null, `${text(value(doc, "issued_at"))} to ${text(value(doc, "expires_at"))}`),
        el("dt", null, "Servers"), el("dd", null, Array.isArray(value(doc, "servers")) ? value(doc, "servers").length : "?"),
        el("dt", null, "Content hash"), el("dd", null, code(main.atReport ? text(main.atReport.content_hash) : "")),
        el("dt", null, "When the report was made"), el("dd", null, `${listState(main.atReport)}${r.generatedAt ? ` (${r.generatedAt})` : ""}`),
        el("dt", null, "Today"), el("dd", null, listState(main.today)),
      ),
    );
    if (r.others.length) {
      parts.push(
        el("p", null, "Other allowlists the report names, each checked as it was when the report was made:"),
        table(
          ["File", "Content hash", "Then"],
          r.others.map((o) => row(code(o.file), code(o.atReport ? short(o.atReport.content_hash) : ""), listState(o.atReport))),
        ),
      );
    }
    return parts;
  }

  function launches(r) {
    const rows = r.launches.map((l) => {
      const list = l.same_allowlist
        ? "this report's list"
        : l.allowlist_file
          ? code(fileName(l.allowlist_file))
          : l.allowlist_hash
            ? el("span", "muted", `${short(l.allowlist_hash)}, not in this folder`)
            : el("span", "muted", "none recorded");
      return row(
        el("td", "nowrap", l.at),
        el("td", "nowrap", el("b", null, l.server)),
        el("td", null, el("span", `status ${l.decision === "allow" ? "allow" : "refuse"}`, l.decision === "allow" ? "Allowed" : "Refused")),
        el("td", null, code(l.code), l.message ? el("div", "muted", digests(l.message)) : null),
        el("td", null, list),
        el("td", null, el("span", "nowrap", code(`${fileName(l.ledger_file)}:${l.ledger_line}`)), el("div", "muted", code(short(l.record_hash)))),
      );
    });
    return [
      el("h2", null, "Launches, from the signed records"),
      r.launchesComplete === false
        ? el("p", "note", "A ledger here has a line that is not a JSON object, so its launches cannot be read as the report read them.")
        : null,
      table(["When (UTC)", "Server", "Decision", "Reason", "Allowlist checked", "Record"], rows),
    ].filter(Boolean);
  }

  function listings(r) {
    const line = (name, checked, good) =>
      el("li", null, code(name), " ", checked.problems.length ? `differs from the records: ${checked.problems.slice(0, 20).join("; ")}` : good);
    return [
      el("h2", null, "The report's own files"),
      el(
        "ul",
        null,
        line("launches.csv", r.csv, `lists exactly the ${plural(r.launches.length, "launch", "launches")} the signed records hold, field for field and in the same order.`),
        line("report.json", r.reportJSON, "agrees with the records, the ledgers and the allowlists in every field it takes from them."),
      ),
    ];
  }

  function keys(r) {
    const issuers = (r.trust || []).map((issuer) =>
      row(issuer.issuer, code(issuer.public_key), issuer.pq_key_id ? code(issuer.pq_key_id) : el("span", "muted", "not pinned")),
    );
    return [
      el("h2", null, "Keys this check trusted"),
      el(
        "dl",
        "list",
        el("dt", null, "Decision key"),
        el("dd", null, code(r.key.value || "none"), r.key.given ? " (entered by you)" : " (from evidence/decision-key.pub)"),
      ),
      issuers.length ? table(["Allowlist issuer", "Ed25519 key", "ML-DSA-65 key id"], issuers) : el("p", null, "No allowlist issuer was trusted."),
      el(
        "p",
        "note",
        "A signature proves who holds a key, not whose key it is. Compare these keys with the ones the machine's owner and the allowlist's issuer gave you, or enter yours above.",
      ),
    ];
  }

  function limits() {
    return [
      el("h2", null, "What this page does not show"),
      el(
        "ul",
        "limits",
        el("li", null, "That no record was removed from the end of a ledger, and no whole ledger left out: the folder carries no checkpoint (completeness NOT VERIFIED in the output)."),
        el("li", null, "That the keys are the machine's and the issuer's, unless you entered them above."),
        el("li", null, "Launches that did not go through pv wrap --allowlist, and what an approved server does."),
        el("li", null, "That this page is the published one: it is the same file for every report a PrivateVault version makes, so compare it with your own copy."),
      ),
    ];
  }

  // ---- wiring ----------------------------------------------------------------

  const drop = $("drop");
  window.addEventListener("dragover", (event) => event.preventDefault());
  window.addEventListener("drop", (event) => event.preventDefault());
  drop.addEventListener("dragover", (event) => {
    event.preventDefault();
    drop.classList.add("over");
  });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", async (event) => {
    event.preventDefault();
    drop.classList.remove("over");
    files = await dropped(event.dataTransfer.items);
    check();
  });
  $("pick").addEventListener("change", async (event) => {
    files = await chosen(event.target.files);
    check();
  });
  $("again").addEventListener("click", check);
})();
