// The lab: the whole response, rehearsed on two captures of the same plant,
// a normal shift and an attack, without a packet leaving this computer. The
// story runs from learning the baseline to catching what departs from it.

import { get, on, post } from "../api.js";
import { count, dateTime, h, plural, problem, replace, segmented } from "../dom.js";
import { importPractice } from "./vulns.js";

export default {
  id: "lab",
  title: "Lab",
  needs: "operate", // left off the bar for roles without it
  mount(root, { navigate }) {
    const view = { lab: null, speed: "1", learning: null };
    const offs = [];

    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Lab"),
        h("p", {}, "Rehearse the whole response on two captures of the same plant: a normal shift, and an attack. Nothing here sends a packet."))));

    const made = h("div", { class: "lab-made", "aria-live": "polite" });
    const learnt = h("div", { class: "lab-made", "aria-live": "polite" });
    const generate = h("button", { type: "button", class: "primary" }, "Generate the lab captures");
    const learn = h("button", { type: "button", disabled: true }, "Learn from the normal shift");
    const replay = h("button", { type: "button", disabled: true }, "Replay the attack");
    const speed = segmented([["1", "At capture speed"], ["0", "As fast as possible"]], view.speed, (key) => {
      view.speed = key;
    }, "Replay speed");

    const step = (title, text, ...controls) => h("li", {}, h("div", { class: "stack" },
      h("div", {}, h("strong", {}, title), " ", text), ...controls));

    root.append(h("section", { class: "plate lab", "aria-labelledby": "lab-steps" },
      h("h3", { id: "lab-steps", class: "visually-hidden" }, "The exercise"),
      h("ol", { class: "steps" },
        step("Generate the captures.",
          "The normal shift: the HMI polling a Modbus PLC, an EtherNet/IP line controller, an IEC-104 RTU and a DNP3 outstation, and the engineering workstation reading identities and uploading the line controller's program. The attack: the same plant, when a station with no business there interrogates it, writes, resets a controller, operates and restarts the outstation, and the engineering workstation writes for the first time.",
          h("div", { class: "row" }, generate), made),
        step("Learn the baseline from the normal shift.",
          "Every source, destination, protocol and class of operation in it becomes an edge of the communication matrix, and the devices go into the inventory.",
          h("div", { class: "row" }, learn, h("button", { type: "button", class: "quiet", onclick: () => navigate("baseline") }, "Open the baseline")), learnt),
        step("Replay the attack against it.",
          "With no HMI given, the stations the baseline learned are the authorised ones. The rules raise the attacker's writes and commands; the baseline also raises what no rule can: a new talker, an operation a pair never did, and the engineering workstation's first write.",
          h("div", { class: "row" }, speed, replay)),
        step("Acknowledge, or accept.",
          "Acknowledge the alarms as they light the banner and add to the timeline what you did. A deviation someone planned is accepted into a new baseline version instead; the audit log records who accepted it.",
          h("div", { class: "row" },
            h("button", { type: "button", onclick: () => navigate("monitor") }, "Open the monitor"),
            h("button", { type: "button", onclick: () => navigate("inventory") }, "Open the inventory"))),
        step("Check the controllers against advisories.",
          "Import the practice feed: three made-up advisories in the NVD's own format, every number in the year 0000 so none is mistaken for a real one. Two name the lab's controllers, one of them as exploited; the third names a device the plant does not have. The Vulnerabilities display shows which device each names, and why. Importing needs the configure permission.",
          h("div", { class: "row" },
            h("button", { type: "button", "data-needs": "configure", onclick: practice }, "Import the practice feed"),
            h("button", { type: "button", class: "quiet", onclick: () => navigate("vulns") }, "Open vulnerabilities"))),
        step("Write the incident report",
          "from the run: the alarms, the ATT&CK mapping, your timeline, and the containment steps to tick off.",
          h("div", { class: "row" }, h("button", { type: "button", onclick: () => navigate("reports") }, "Open reports"))),
        step("Send a test event to your SIEM",
          "and check it arrived, so the next real alarm reaches the SOC too.",
          h("div", { class: "row" }, h("button", { type: "button", onclick: () => navigate("siem") }, "Open SIEM")))),
    ));

    function drawMade() {
      const lab = view.lab;
      learn.disabled = !lab?.normal || Boolean(view.learning);
      replay.disabled = !lab?.capture;
      if (!lab?.capture) {
        replace(made);
        return;
      }
      replace(made, h("dl", { class: "facts" },
        lab.normal ? [h("dt", {}, "Normal shift"), h("dd", {}, `${lab.normal.name}, ${count(lab.normal.packets ?? 0)} packets`)] : null,
        h("dt", {}, "Attack"), h("dd", {}, `${lab.capture.name}, ${count(lab.capture.packets ?? 0)} packets`),
        h("dt", {}, "Made"), h("dd", {}, `${dateTime(lab.capture.created_at)} UTC`)));
    }

    async function drawLearnt() {
      try {
        const learned = await get("/baselines");
        const current = learned.current;
        replace(learnt, current
          ? h("dl", { class: "facts" },
            h("dt", {}, "Baseline"), h("dd", {}, `Version ${current.version}: ${plural(current.edges, "edge")}, from ${current.origin}`),
            h("dt", {}, "HMI"), h("dd", {}, current.suggestion.hmi.join(", ") || "-"),
            h("dt", {}, "Engineering"), h("dd", {}, current.suggestion.engineering.join(", ") || "-"),
            h("dt", {}, "Protected"), h("dd", {}, current.suggestion.plcs.join(", ") || "-"))
          : null);
      } catch (error) {
        problem(error);
      }
    }

    async function practice(event) {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await importPractice();
        navigate("vulns");
      } catch (error) {
        problem(error);
        button.disabled = false;
      }
    }

    generate.addEventListener("click", async () => {
      generate.disabled = true;
      try {
        view.lab = await post("/lab");
        drawMade();
        learn.focus();
      } catch (error) {
        problem(error);
      } finally {
        generate.disabled = false;
      }
    });

    learn.addEventListener("click", async () => {
      const lab = view.lab;
      if (!lab?.normal) return;
      learn.disabled = true;
      try {
        const run = await post("/baselines/learn", { capture_id: lab.normal.id, note: "Lab normal shift" });
        view.learning = run.id;
        replace(learnt, h("span", { class: "muted" }, "Learning..."));
      } catch (error) {
        problem(error);
        learn.disabled = false;
      }
    });

    replay.addEventListener("click", async () => {
      const lab = view.lab;
      if (!lab?.capture) return;
      replay.disabled = true;
      // With a learned baseline the HMI is left blank, so its stations stand in;
      // without one, the lab's own baseline is given.
      const learned = (await get("/baselines").catch(() => null))?.current;
      const baseline = learned ? { hmi: "", plcs: "" } : { hmi: lab.hmi, plcs: lab.plcs };
      try {
        const run = await post("/monitor/replay", {
          capture_id: lab.capture.id, ...baseline, min_severity: "medium", speed: Number(view.speed), learned: true,
        });
        navigate("monitor", { run: run.id });
      } catch (error) {
        problem(error);
        replay.disabled = false;
      }
    });

    offs.push(
      on("run", (event) => {
        if (event.kind !== "learn" || event.status === "running") return;
        view.learning = null;
        if (event.status === "failed") replace(learnt, h("span", { class: "error-text" }, event.error));
        else drawLearnt();
        drawMade();
      }),
      on("baseline", drawLearnt),
    );

    // Captures made earlier can be used at once.
    get("/lab").then((state) => {
      if (state.capture && !view.lab) {
        view.lab = state;
        drawMade();
      }
    }).catch(problem);
    drawLearnt();

    return () => offs.forEach((off) => off());
  },
};
