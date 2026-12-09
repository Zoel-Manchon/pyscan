// Data: what this console keeps, for how long, and how to back it up.
//
// For administrators. Left alone a console keeps everything; here each of three
// kinds of data can be kept for a number of days instead. The purge runs a few
// minutes after start and every six hours, and on "Purge now". Keeping less is
// confirmed first, because what is older goes at the next purge. Backups are
// made with `pyscan data backup`, which is safe while the console runs, so the
// display shows the commands rather than a button: a backup belongs on another
// disk, chosen by whoever schedules it.

import { get, on, post, put } from "../api.js";
import { ago, bytes, confirm, count, dateTime, h, plural, problem, replace, select, toast } from "../dom.js";

const KINDS = [
  {
    key: "work_days",
    label: "Finished work",
    hint: "Closed alarms and their notes, timeline entries, the inventory's change log, scan results. Open and acknowledged alarms are always kept.",
    choices: [30, 90, 180, 365, 730, 1825],
  },
  {
    key: "audit_days",
    label: "Audit log",
    hint: "Who did what, and when. A compliance regime may ask for a year or more.",
    choices: [90, 180, 365, 730, 1825, 3650],
  },
  {
    key: "capture_days",
    label: "Captures",
    hint: "Recorded, uploaded and lab captures. A file opened from disk is never deleted.",
    choices: [7, 30, 90, 180, 365],
  },
];

const SPANS = { 180: "Six months", 365: "A year", 730: "Two years", 1825: "Five years", 3650: "Ten years" };
const span = (days) => (days ? SPANS[days] ?? `${count(days)} days` : "For good");

const REMOVED = [
  ["alerts", "closed alarm", "closed alarms"],
  ["notes", "note", "notes"],
  ["timeline", "timeline entry", "timeline entries"],
  ["changes", "inventory change", "inventory changes"],
  ["scan_results", "scan result", "scan results"],
  ["audit", "audit entry", "audit entries"],
  ["captures", "capture", "captures"],
];

function removedText(counts) {
  const parts = REMOVED.filter(([key]) => counts[key]).map(([key, one, many]) => plural(counts[key], one, many));
  return parts.length ? parts.join(", ") : "Nothing was old enough";
}

// The shell quotes a folder with spaces; a path is shown only in the desktop window.
const quoted = (path) => (/[\s"']/.test(path) ? `"${path.replaceAll('"', '\\"')}"` : path);

export default {
  id: "data",
  title: "Data",
  needs: "manage",
  mount(root) {
    const view = { status: null };
    const offs = [];

    const figures = h("div", { class: "figures" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Data"),
        h("p", {}, "What this console keeps, for how long, and how to back it up.")),
      figures));

    const pickers = Object.fromEntries(KINDS.map((kind) => [kind.key, select([], "", { id: `keep-${kind.key}` })]));
    const save = h("button", { type: "button", class: "primary" }, "Save the policy");
    const purgeNow = h("button", { type: "button" }, "Purge now");
    const purgeHint = h("span", { class: "hint" });
    const last = h("div");
    const commands = h("div", { class: "stack" });
    const chain = h("div", { class: "stack", "aria-live": "polite" });

    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "data-keep" },
          h("div", { class: "plate-head" }, h("h3", { id: "data-keep" }, "How long data is kept"),
            h("span", { class: "hint" }, "Older data is deleted at the next purge")),
          h("div", { class: "stack" },
            KINDS.map((kind) => h("label", { class: "field" }, h("span", {}, kind.label), pickers[kind.key], h("span", { class: "hint" }, kind.hint))),
            h("div", { class: "row" }, save))),
        h("section", { class: "plate", "aria-labelledby": "data-purge" },
          h("div", { class: "plate-head" }, h("h3", { id: "data-purge" }, "Purge")),
          h("div", { class: "stack" },
            last,
            h("div", { class: "row" }, purgeNow, purgeHint))),
        h("section", { class: "plate", "aria-labelledby": "data-never" },
          h("div", { class: "plate-head" }, h("h3", { id: "data-never" }, "Never purged")),
          h("p", { class: "muted" }, "Open and acknowledged alarms, runs, reports, baselines, the inventory, accounts, sensors, and files opened from disk."))),
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "data-chain" },
          h("div", { class: "plate-head" }, h("h3", { id: "data-chain" }, "Audit log integrity")),
          chain),
        h("section", { class: "plate", "aria-labelledby": "data-backup" },
          h("div", { class: "plate-head" }, h("h3", { id: "data-backup" }, "Backups")),
          commands))));

    // -- drawing ------------------------------------------------------------------
    function drawFigures(s) {
      replace(figures,
        h("div", {}, h("span", { class: "figure" }, bytes(s.database.size)), h("span", { class: "label" }, "Database")),
        h("div", {}, h("span", { class: "figure" }, bytes(s.captures.size)),
          h("span", { class: "label" }, plural(s.captures.count, "capture"))),
        h("div", {}, h("span", { class: "figure" }, s.last_purge ? ago(s.last_purge.at) : "Never"),
          h("span", { class: "label" }, "Last purge")));
    }

    function drawPolicy(s) {
      for (const kind of KINDS) {
        const current = s.policy[kind.key];
        const [low, high] = s.limits[kind.key];
        const days = kind.choices.filter((d) => d >= low && d <= high);
        if (current && !days.includes(current)) days.push(current);
        days.sort((a, b) => a - b);
        const picker = pickers[kind.key];
        replace(picker, [["", "For good"], ...days.map((d) => [String(d), span(d)])].map(([value, label]) =>
          h("option", { value, selected: value === (current ? String(current) : "") }, label)));
      }
    }

    function drawPurge(s) {
      const kept = KINDS.every((kind) => !s.policy[kind.key]);
      purgeNow.disabled = kept;
      purgeHint.textContent = kept
        ? "Everything is kept for good, so there is nothing to purge."
        : `The purge also runs every ${count(s.every_hours)} hours on its own.`;
      const p = s.last_purge;
      replace(last, p
        ? h("dl", { class: "facts" },
          h("dt", {}, "Last purge"), h("dd", {}, `${dateTime(p.at)} UTC (${ago(p.at)})`),
          h("dt", {}, "By"), h("dd", {}, p.by ?? "-"),
          h("dt", {}, "Removed"), h("dd", {}, removedText(p)))
        : h("p", { class: "muted" }, "No purge has run yet."));
    }

    function drawCommands(s) {
      const where = s.folder ? ` --data-dir ${quoted(s.folder)}` : "";
      const line = (text, label) => h("pre", { class: "line-sent", tabindex: "0", "aria-label": label }, text);
      replace(commands,
        h("p", {}, "Back up from the computer the console runs on. A backup is safe to take while it runs; schedule one a day with cron, a systemd timer or the Windows Task Scheduler, onto another disk."),
        line(`pyscan data backup --to <folder>${where} --keep 14`, "Command that makes a backup and keeps the newest fourteen"),
        h("p", { class: "muted" }, "Add --with-captures to include the captures. A backup holds the password hashes and the sensors' certificate authority: keep it like a key."),
        h("p", {}, "Check a backup without restoring it:"),
        line("pyscan data verify <file>", "Command that checks a backup"),
        h("p", {}, "Restore with the console stopped. What the backup replaces is moved aside, never deleted:"),
        line(`pyscan data restore <file>${where}`, "Command that restores a backup"),
        s.folder ? h("p", { class: "hint" }, `This console's data folder is ${s.folder}.`) : null);
    }

    function draw() {
      const s = view.status;
      if (!s) return;
      drawFigures(s);
      drawPolicy(s);
      drawPurge(s);
      drawCommands(s);
    }

    function drawChain(c) {
      const check = h("button", { type: "button", class: "small" }, "Check again");
      check.addEventListener("click", loadChain);
      const exporting = h("button", { type: "button", class: "small quiet" }, c.export ? "Stop sending the head" : "Send the head to the SIEM");
      exporting.addEventListener("click", () => setExport(!c.export));
      const sent = c.last_export ? `Last sent ${ago(c.last_export.at)} (row ${c.last_export.id}, to ${plural(c.last_export.destinations, "destination")}).` : "Not sent yet.";
      replace(chain,
        c.ok ? h("p", {}, h("b", {}, "The chain holds. "), `${count(c.checked)} ${c.checked === 1 ? "row" : "rows"} checked${c.anchored ? `, from the anchor left by the purge through row ${c.anchor.id}` : ""}.`)
          : h("p", { class: "error-text", role: "alert" }, h("b", {}, `The chain breaks at row ${c.broken_at}. `), `${c.reason}. The ${count(c.checked)} rows before it hold. Someone changed the audit log outside pyscan: keep a copy of the database for an investigation.`),
        c.ok && c.head_id ? h("dl", { class: "facts" }, h("dt", {}, "Head"), h("dd", {}, h("code", { class: "hash" }, `row ${c.head_id}, sha256 ${c.head}`))) : null,
        h("p", { class: "muted" }, "Each entry carries a hash over the one before it, so an entry changed, removed or slipped in shows here. From the command line: pyscan data verify-audit."),
        c.siem ? h("p", { class: "hint" }, c.export ? `The head goes to every SIEM destination after each purge and once a day. ${sent}` : "Sending the head to the SIEM each day lets someone else hold proof of what the log said.") : null,
        h("div", { class: "row" }, check, c.siem ? exporting : null));
    }

    async function loadChain() {
      try {
        drawChain(await get("/audit/chain"));
      } catch (error) {
        problem(error);
      }
    }

    async function setExport(enabled) {
      if (enabled) {
        const ok = await confirm({
          title: "Send the audit chain's head to the SIEM?",
          body: h("p", {}, "One event to every enabled SIEM destination now, then after each purge and once a day: the newest row's number and hash. No audit entries themselves leave the console. The change is recorded in the audit log."),
          confirmLabel: "Send the head",
        });
        if (!ok) return;
      }
      try {
        drawChain(await put("/audit/chain/export", { enabled }));
        toast(enabled ? "The chain's head goes to the SIEM." : "The chain's head is no longer sent.");
      } catch (error) {
        problem(error);
      }
    }

    async function load() {
      loadChain();
      try {
        view.status = await get("/maintenance");
        draw();
      } catch (error) {
        problem(error);
      }
    }

    // -- actions ------------------------------------------------------------------------
    async function savePolicy() {
      const before = view.status?.policy ?? {};
      const changes = {};
      for (const kind of KINDS) {
        const chosen = pickers[kind.key].value ? Number(pickers[kind.key].value) : null;
        if (chosen !== (before[kind.key] ?? null)) changes[kind.key] = chosen;
      }
      if (!Object.keys(changes).length) {
        toast("The policy is as it was.");
        return;
      }
      const shorter = KINDS.filter((kind) => kind.key in changes && changes[kind.key] !== null
        && (before[kind.key] === null || before[kind.key] === undefined || changes[kind.key] < before[kind.key]));
      if (shorter.length) {
        const ok = await confirm({
          title: "Keep less data?",
          body: h("div", { class: "stack" },
            h("ul", {}, shorter.map((kind) => h("li", {}, `${kind.label}: from ${span(before[kind.key]).toLowerCase()} to ${span(changes[kind.key]).toLowerCase()}`))),
            h("p", { class: "muted" }, "What is older is deleted at the next purge, within a few hours, and only a backup brings it back. The change is recorded in the audit log.")),
          confirmLabel: "Save the policy",
        });
        if (!ok) {
          drawPolicy(view.status);
          return;
        }
      }
      save.disabled = true;
      try {
        view.status = await put("/retention", changes);
        draw();
        toast("The retention policy is saved.");
      } catch (error) {
        problem(error);
      } finally {
        save.disabled = false;
      }
    }

    async function purge() {
      const s = view.status;
      if (!s) return;
      const ok = await confirm({
        title: "Purge now?",
        body: h("div", { class: "stack" },
          h("p", {}, "Deletes what the policy no longer keeps:"),
          h("ul", {}, KINDS.filter((kind) => s.policy[kind.key]).map((kind) => h("li", {}, `${kind.label} older than ${span(s.policy[kind.key]).toLowerCase()}`))),
          h("p", { class: "muted" }, "Only a backup brings it back. The purge is recorded in the audit log.")),
        confirmLabel: "Purge now",
      });
      if (!ok) return;
      purgeNow.disabled = true;
      try {
        const done = await post("/retention/purge");
        toast(done.removed ? `Purged: ${removedText(done)}.` : "Nothing was old enough to purge.");
      } catch (error) {
        problem(error);
      } finally {
        purgeNow.disabled = false;
      }
      load();
    }

    save.addEventListener("click", savePolicy);
    purgeNow.addEventListener("click", purge);
    offs.push(on("maintenance", load), on("resync", load));
    load();
    return () => offs.forEach((off) => off());
  },
};
