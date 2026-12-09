// Webhooks: tell other systems (a ticketing tool, a CMDB, a chat bot) what
// happened. Each delivery is signed with HMAC-SHA256 over a timestamp and the
// body; a receiver that is down is tried again, twice as late each time, and
// after eight tries the delivery waits here as a dead letter. Adding one sends
// data off this computer, so it is confirmed first and audited.

import { del, get, on, patch, post } from "../api.js";
import { ago, confirm, count, dateTime, empty, h, plural, problem, replace, toast } from "../dom.js";

export default {
  id: "webhooks",
  title: "Webhooks",
  needs: "configure",
  mount(root) {
    const view = { hooks: [], events: [], dead: [] };
    const offs = [];
    const list = h("div");
    const dead = h("div");
    const secretBox = h("div", { "aria-live": "polite" });
    const url = h("input", { id: "hook-url", class: "mono", placeholder: "https://tickets.example/pyscan", autocomplete: "off", spellcheck: "false" });
    const choices = h("fieldset", { class: "choices" }, h("legend", {}, "Send"));
    const add = h("button", { type: "button", class: "primary" }, "Add webhook");

    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Webhooks"),
        h("p", {}, "Send alarms and task changes to another system as signed JSON. Only the events you choose are sent."))));
    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "hooks-list" },
          h("div", { class: "plate-head" }, h("h3", { id: "hooks-list" }, "Webhooks")), list, secretBox),
        h("section", { class: "plate", "aria-labelledby": "hooks-dead" },
          h("div", { class: "plate-head" }, h("h3", { id: "hooks-dead" }, "Dead letters")), dead)),
      h("section", { class: "plate", "aria-labelledby": "hooks-add" },
        h("div", { class: "plate-head" }, h("h3", { id: "hooks-add" }, "Add a webhook")),
        h("label", { class: "field" }, h("span", {}, "URL"), url, h("span", { class: "hint" }, "https:// is best: http:// sends the events in the clear")),
        choices,
        h("div", { class: "row spaced" }, add),
        h("p", { class: "hint spaced" }, "Each request carries X-Pyscan-Timestamp and X-Pyscan-Signature: v1= and the hex HMAC-SHA256 of the timestamp, a dot and the body, keyed with the webhook's secret. Refuse a timestamp more than five minutes from your clock."))));

    function drawChoices() {
      if (choices.childElementCount > 1 || !view.events.length) return;
      for (const e of view.events) {
        choices.append(h("label", { class: "check" }, h("input", { type: "checkbox", value: e.event, checked: e.event === "alert.raised" }), ` ${e.words}`));
      }
    }

    function lastCell(hook) {
      if (!hook.last) return h("span", { class: "muted" }, "Nothing sent yet");
      if (hook.last.ok) return `Delivered ${ago(hook.last.at)}`;
    const error = hook.last.error ?? "Failed";
    const short = error.length > 60 ? `${error.slice(0, 59)}…` : error;
    return h("span", { class: "error-text", title: error }, `${short}, ${ago(hook.last.at)}`);
    }

    function drawList() {
      if (!view.hooks.length) {
        replace(list, empty("No webhook yet", "Add one to send alarms or task changes to another system."));
      } else {
        replace(list, h("div", { class: "table-wrap" }, h("table", {},
          h("caption", { class: "visually-hidden" }, "Webhooks"),
          h("thead", {}, h("tr", {}, ["URL", "Events", "Last", "Waiting", "Dead", ""].map((label, i) => h("th", { scope: "col", class: i === 3 || i === 4 ? "num" : "" }, label)))),
          h("tbody", {}, view.hooks.map((hook) => h("tr", {},
            h("td", { class: "mono" }, hook.url, hook.enabled ? null : h("span", { class: "muted" }, " (paused)")),
            h("td", {}, hook.events.join(", ")),
            h("td", {}, lastCell(hook)),
            h("td", { class: "num" }, count(hook.waiting)),
            h("td", { class: `num ${hook.dead ? "error-text" : ""}` }, count(hook.dead)),
            h("td", { class: "row-actions" },
              h("button", { type: "button", class: "small", onclick: () => test(hook) }, "Send a test"),
              h("button", { type: "button", class: "small", onclick: () => setEnabled(hook, !hook.enabled) }, hook.enabled ? "Pause" : "Resume"),
              h("button", { type: "button", class: "small quiet", onclick: () => remove(hook) }, "Remove"))))))));
      }
      if (!view.dead.length) {
        replace(dead, h("p", { class: "muted" }, "None: every delivery reached its receiver or is still being tried."));
        return;
      }
      replace(dead, h("div", { class: "table-wrap" }, h("table", {},
        h("caption", { class: "visually-hidden" }, "Dead letters"),
        h("thead", {}, h("tr", {}, ["Event", "Made", "Tries", "Last error", ""].map((label) => h("th", { scope: "col" }, label)))),
        h("tbody", {}, view.dead.map((d) => h("tr", {},
          h("td", { class: "mono" }, d.event),
          h("td", {}, `${dateTime(d.created_at)} UTC`),
          h("td", { class: "num" }, count(d.attempts)),
          h("td", { class: "error-text" }, d.error ?? ""),
          h("td", { class: "row-actions" },
            h("button", { type: "button", class: "small", onclick: () => act(post(`/webhooks/dead/${d.id}/retry`), "Sending it again.") }, "Retry"),
            h("button", { type: "button", class: "small quiet", onclick: () => act(del(`/webhooks/dead/${d.id}`), "Discarded.") }, "Discard"))))))));
    }

    async function load() {
      try {
        const data = await get("/webhooks");
        view.hooks = data.hooks;
        view.events = data.events;
        view.dead = data.dead;
      } catch (error) {
        problem(error);
        return;
      }
      drawChoices();
      drawList();
    }

    async function act(promise, done) {
      try {
        await promise;
        toast(done);
        load();
      } catch (error) {
        problem(error);
      }
    }

    async function test(hook) {
      try {
        const r = await post(`/webhooks/${hook.id}/test`);
        toast(r.ok ? `${hook.url} took the test.` : `${hook.url} did not take the test: ${r.error}`, r.ok ? "info" : "problem");
        load();
      } catch (error) {
        problem(error);
      }
    }

    const setEnabled = (hook, enabled) => act(patch(`/webhooks/${hook.id}`, { enabled }), enabled ? `Sending to ${hook.url} again.` : `Paused ${hook.url}.`);

    async function remove(hook) {
      const yes = await confirm({
        title: `Stop sending to ${hook.url}?`,
        body: h("p", {}, `Deliveries still waiting for it (${count(hook.waiting + hook.dead)}) are dropped.`),
        confirmLabel: "Remove the webhook",
      });
      if (yes) act(del(`/webhooks/${hook.id}`), `Removed ${hook.url}.`);
    }

    add.addEventListener("click", async () => {
      const events = [...choices.querySelectorAll("input:checked")].map((box) => box.value);
      const body = { url: url.value.trim(), events };
      if (!body.url) {
        url.focus();
        return;
      }
      add.disabled = true;
      try {
        let made;
        try {
          made = await post("/webhooks", body);
        } catch (error) {
          if (error.status !== 428 || !error.body?.plan) throw error;
          const plan = error.body.plan;
          const yes = await confirm({
            title: `Send events to ${plan.url}?`,
            body: [
              h("p", {}, `pyscan will send ${plural(plan.events.length, "kind")} of event from this computer to that address:`),
              h("ul", {}, plan.words.map((w) => h("li", {}, w))),
              h("p", {}, plan.holds),
              plan.cleartext ? h("div", { class: "caution", role: "note" }, h("strong", {}, "In the clear. "), "This address is http://: anyone on the path can read the events. Use https:// where the receiver offers it.") : null,
              h("p", { class: "hint" }, "The audit log records this with the address and the events."),
            ],
            confirmLabel: "Add the webhook",
          });
          if (!yes) return;
          made = await post("/webhooks", { ...body, confirmed: true });
        }
        url.value = "";
        replace(secretBox, h("div", { class: "caution spaced", role: "note" },
          h("strong", {}, "The signing secret, shown once. "), "Copy it into the receiver now: ",
          h("code", { class: "mono" }, made.secret)));
        toast(`Sending to ${made.hook.url}.`);
        load();
      } catch (error) {
        problem(error);
      } finally {
        add.disabled = false;
      }
    });

    offs.push(on("webhooks", load), on("resync", load));
    load();
    return () => offs.forEach((off) => off());
  },
};
