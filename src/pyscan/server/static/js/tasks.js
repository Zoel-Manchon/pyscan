// Remediation: turn an alarm or a vulnerability into a task someone owns.
// The engine returns the task still being worked when there already is one,
// so pressing the button twice, or two people pressing it, makes one task.

import { post } from "./api.js";
import { problem, toast } from "./dom.js";

export async function createTask(source, ref, navigate, button) {
  if (button) button.disabled = true;
  try {
    const task = await post("/tasks", { source, ref: String(ref) });
    toast(task.existing ? `Task ${task.id} already tracks this.` : `Made task ${task.id}: ${task.title}`);
    navigate("tasks", { task: task.id });
  } catch (error) {
    problem(error);
  } finally {
    if (button) button.disabled = false;
  }
}
