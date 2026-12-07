// The lab: the whole response, rehearsed on a capture with an attack inside
// it, without a packet leaving this computer.

import { get, post } from "../api.js";
import { count, dateTime, h, problem, replace, segmented } from "../dom.js";

export default {
  id: "lab",
  title: "Lab",
  mount(root, { navigate }) {
    const view = { lab: null, speed: "1" };

    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Lab"),
        h("p", {}, "Rehearse the whole response on a capture with an attack inside it. Nothing here sends a packet."))));

    const made = h("div", { class: "lab-made", "aria-live": "polite" });
    const generate = h("button", { type: "button", class: "primary" }, "Generate the lab capture");
    const replay = h("button", { type: "button", disabled: true }, "Replay it in the monitor");
    const speed = segmented([["1", "At capture speed"], ["0", "As fast as possible"]], view.speed, (key) => {
      view.speed = key;
    }, "Replay speed");

    root.append(h("section", { class: "plate lab", "aria-labelledby": "lab-steps" },
      h("h3", { id: "lab-steps", class: "visually-hidden" }, "The exercise"),
      h("ol", { class: "steps" },
        h("li", {}, h("div", { class: "stack" },
          h("div", {}, h("strong", {}, "Generate the capture. "),
            "Normal Modbus polling from the HMI; then a station with no business on the OT segment interrogates the PLC and the RTU, writes a coil and a register, and sends IEC-104 commands, one of which stops the RTU reporting."),
          h("div", { class: "row" }, generate), made)),
        h("li", {}, h("div", { class: "stack" },
          h("div", {}, h("strong", {}, "Replay it in the monitor, "),
            "with the lab's baseline: the HMI and the protected controllers. At capture speed the alarms arrive one by one over about fifteen seconds."),
          h("div", { class: "row" }, speed, replay))),
        h("li", {}, h("div", { class: "stack" },
          h("div", {}, h("strong", {}, "Acknowledge the alarms "),
            "as they light the banner, and add to the timeline what you would have done: who you called, what you isolated."),
          h("div", { class: "row" }, h("button", { type: "button", onclick: () => navigate("monitor") }, "Open the monitor")))),
        h("li", {}, h("div", { class: "stack" },
          h("div", {}, h("strong", {}, "Write the incident report "),
            "from the run: the alarms, the ATT&CK mapping, your timeline, and the containment steps to tick off."),
          h("div", { class: "row" }, h("button", { type: "button", onclick: () => navigate("reports") }, "Open reports")))),
        h("li", {}, h("div", { class: "stack" },
          h("div", {}, h("strong", {}, "Send a test event to your SIEM "),
            "and check it arrived, so the next real alarm reaches the SOC too."),
          h("div", { class: "row" }, h("button", { type: "button", onclick: () => navigate("siem") }, "Open SIEM")))))));

    function drawMade() {
      const lab = view.lab;
      replay.disabled = !lab;
      if (!lab) {
        replace(made);
        return;
      }
      replace(made, h("dl", { class: "facts" },
        h("dt", {}, "Capture"), h("dd", {}, `${lab.capture.name}, ${count(lab.capture.packets ?? 0)} packets`),
        h("dt", {}, "Made"), h("dd", {}, `${dateTime(lab.capture.created_at)} UTC`),
        h("dt", {}, "HMI"), h("dd", {}, lab.hmi),
        h("dt", {}, "Protected"), h("dd", {}, lab.plcs)));
    }

    generate.addEventListener("click", async () => {
      generate.disabled = true;
      try {
        view.lab = await post("/lab");
        drawMade();
        replay.focus();
      } catch (error) {
        problem(error);
      } finally {
        generate.disabled = false;
      }
    });

    replay.addEventListener("click", async () => {
      const lab = view.lab;
      if (!lab) return;
      replay.disabled = true;
      try {
        const run = await post("/monitor/replay", {
          capture_id: lab.capture.id, hmi: lab.hmi, plcs: lab.plcs, min_severity: "medium", speed: Number(view.speed),
        });
        navigate("monitor", { run: run.id });
      } catch (error) {
        problem(error);
        replay.disabled = false;
      }
    });

    // A lab capture made earlier can be replayed at once, with the lab's own baseline.
    get("/lab").then((state) => {
      if (state.capture && !view.lab) {
        view.lab = state;
        drawMade();
      }
    }).catch(problem);

    return null;
  },
};
