// Who is signed in, and what the page lets them do.
//
// The engine decides every request by the session's role; the page follows
// along so nobody is offered a button that will be refused. The body carries
// one class per permission held (`can-operate`, ...), and anything marked
// `data-needs="<permission>"` is hidden when that class is missing.

import { del, post } from "./api.js";
import { field, h, replace, toast } from "./dom.js";

export const PERMISSIONS = ["view", "operate", "configure", "transmit", "manage"];

export function can(me, permission) {
  return Boolean(me?.permissions?.includes(permission));
}

export function applyPermissions(me) {
  for (const permission of PERMISSIONS) document.body.classList.toggle(`can-${permission}`, can(me, permission));
}

// Mark a control as needing a permission: hidden from roles without it.
export function needs(node, permission) {
  node.dataset.needs = permission;
  return node;
}

const ROLE_WORD = { viewer: "Viewer", operator: "Operator", analyst: "Analyst", engineer: "Engineer", admin: "Administrator" };

export function roleWord(role) {
  return ROLE_WORD[role] ?? role ?? "";
}

export async function signOut() {
  try {
    await del("/session");
  } catch {
    // Signed out already: the sign-in page is where this ends either way.
  }
  window.location.replace("/");
}

function dialogNode() {
  return document.getElementById("account-dialog");
}

// The password dialog. Forced: the session holds a one-time password and can do
// nothing else until it is changed, so the dialog cannot be dismissed.
export function changePassword(me, { forced = false } = {}) {
  const dialog = dialogNode();
  return new Promise((resolve) => {
    const current = h("input", { type: "password", id: "pw-current", autocomplete: "current-password", maxlength: "1024", required: true });
    const fresh = h("input", { type: "password", id: "pw-new", autocomplete: "new-password", maxlength: "1024", required: true, minlength: "12" });
    const again = h("input", { type: "password", id: "pw-again", autocomplete: "new-password", maxlength: "1024", required: true });
    const message = h("p", { class: "error-text", role: "alert" });
    const save = h("button", { type: "submit", class: "primary" }, "Change password");
    const cancel = forced ? h("button", { type: "button", onclick: signOut }, "Sign out")
      : h("button", { type: "button", onclick: () => finish(false) }, "Cancel");
    const say = (text, input = null) => {
      message.textContent = text;
      for (const node of [current, fresh, again]) node.removeAttribute("aria-invalid");
      if (input) {
        input.setAttribute("aria-invalid", "true");
        input.focus();
      }
    };
    const form = h("form", { class: "account-form", novalidate: true },
      h("div", { class: "confirm-body" },
        h("h2", { id: "account-dialog-title" }, forced ? "Choose your password" : "Change your password"),
        forced ? h("p", {}, `Signed in as ${me.name} with a one-time password. Choose your own to go on: at least 12 characters, and a few words together are easy to remember and hard to guess.`)
          : h("p", { class: "muted" }, "At least 12 characters. A few words together are easy to remember and hard to guess."),
        field(forced ? "One-time password" : "Current password", current),
        field("New password", fresh),
        field("New password again", again),
        message),
      h("div", { class: "confirm-foot" }, cancel, save));
    let done = false;
    function finish(answer) {
      done = true;
      dialog.close();
      resolve(answer);
    }
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!current.value) return say("Enter the password you signed in with.", current);
      if (fresh.value.length < 12) return say("The new password needs at least 12 characters.", fresh);
      if (fresh.value !== again.value) return say("The two new passwords are not the same.", again);
      save.disabled = true;
      try {
        await post("/session/password", { current: current.value, new: fresh.value });
        toast("Password changed.");
        finish(true);
      } catch (error) {
        say(error.message, error.message.includes("current") ? current : fresh);
      } finally {
        save.disabled = false;
      }
    });
    replace(dialog, form);
    dialog.oncancel = (event) => {
      if (forced) event.preventDefault();
    };
    // A browser may close a modal on Escape even when cancel is refused (it does
    // when nobody has clicked the page yet): a forced dialog comes straight back.
    dialog.onclose = () => {
      if (done) return;
      if (forced) {
        dialog.showModal();
        current.focus();
      } else {
        done = true;
        resolve(false);
      }
    };
    dialog.showModal();
    current.focus();
  });
}

// Who is signed in, at the end of the display bar: their name, role, and the way out.
export function accountChip(me) {
  const local = me.source === "local";
  const menu = h("div", { class: "account-menu", id: "account-menu", role: "menu", hidden: true },
    local ? h("button", { type: "button", role: "menuitem", class: "quiet", onclick: () => { close(); changePassword(me); } }, "Change password") : null,
    h("button", { type: "button", role: "menuitem", class: "quiet", onclick: signOut }, "Sign out"));
  const toggle = h("button", {
    type: "button", class: "account-toggle", "aria-haspopup": "menu", "aria-expanded": "false",
    "aria-controls": "account-menu", title: `Signed in as ${me.name}`,
  },
  h("span", { class: "account-name" }, me.name),
  me.role ? h("span", { class: "account-role" }, roleWord(me.role)) : null);
  function close() {
    menu.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
  }
  toggle.addEventListener("click", () => {
    const open = menu.hidden;
    menu.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
    if (open) menu.querySelector("button")?.focus();
  });
  menu.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      close();
      toggle.focus();
    }
  });
  document.addEventListener("click", (event) => {
    if (!menu.hidden && !menu.contains(event.target) && !toggle.contains(event.target)) close();
  });
  return h("div", { class: "account" }, toggle, menu);
}
