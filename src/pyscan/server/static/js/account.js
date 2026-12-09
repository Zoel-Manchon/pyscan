// Who is signed in, and what the page lets them do.
//
// The engine decides every request by the session's role; the page follows
// along so nobody is offered a button that will be refused. The body carries
// one class per permission held (`can-operate`, ...), and anything marked
// `data-needs="<permission>"` is hidden when that class is missing.

import { del, get, post } from "./api.js";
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
    local ? h("button", { type: "button", role: "menuitem", class: "quiet", onclick: () => { close(); twoFactor(me); } }, "Two-factor sign-in") : null,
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

// -- two-factor sign-in ---------------------------------------------------------------
// The QR code arrives as rows of 0 and 1, made on the console: the secret never
// goes to a web service. It is drawn on a canvas, dark on light with a quiet zone.
function qrCanvas(rows) {
  const scale = 5;
  const quiet = 4;
  const size = (rows.length + quiet * 2) * scale;
  const canvas = h("canvas", { class: "qr", width: String(size), height: String(size), role: "img",
    "aria-label": "QR code for your authenticator app; the key is written beside it for typing in" });
  const pen = canvas.getContext("2d");
  if (!pen) return canvas;
  pen.fillStyle = "#ffffff";
  pen.fillRect(0, 0, size, size);
  pen.fillStyle = "#000000";
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x += 1) {
      if (row[x] === "1") pen.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
    }
  });
  return canvas;
}

// Set up, look at or turn off one's own second factor. Forced: the console's
// policy asks this account for one, and the session can do nothing else until then.
export async function twoFactor(me, { forced = false } = {}) {
  const dialog = dialogNode();
  let state;
  try {
    state = await get("/session/mfa");
  } catch (error) {
    toast(error.message);
    return false;
  }
  return new Promise((resolve) => {
    let done = false;
    const message = h("p", { class: "error-text", role: "alert" });
    const body = h("div", { class: "confirm-body" });
    const foot = h("div", { class: "confirm-foot" });
    const form = h("form", { class: "account-form", novalidate: true }, body, foot);
    let onSubmit = null;
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (onSubmit) onSubmit();
    });
    function finish(answer) {
      done = true;
      dialog.close();
      resolve(answer);
    }
    const leave = () => (forced ? h("button", { type: "button", onclick: signOut }, "Sign out")
      : h("button", { type: "button", onclick: () => finish(false) }, "Close"));
    const codeInput = (id) => h("input", { id, autocomplete: "one-time-code", inputmode: "numeric", maxlength: "32", spellcheck: "false", required: true });

    function showRecovery(codes) {
      const list = h("ol", { class: "recovery-codes", tabindex: "0", "aria-label": "Recovery codes" }, codes.map((c) => h("li", {}, h("code", {}, c))));
      replace(body,
        h("h2", { id: "account-dialog-title" }, "Two-factor sign-in is on"),
        h("p", {}, "Keep these recovery codes somewhere safe, away from your phone. Each one signs you in once if the phone is lost. They are not shown again."),
        list);
      onSubmit = () => finish(true);
      replace(foot, h("button", { type: "submit", class: "primary" }, "I have kept them"));
      list.focus();
    }

    async function setUp() {
      let made;
      try {
        made = await post("/session/mfa");
      } catch (error) {
        replace(body, h("h2", { id: "account-dialog-title" }, "Two-factor sign-in"), h("p", { class: "error-text" }, error.message));
        replace(foot, leave());
        return;
      }
      const code = codeInput("mfa-code");
      const save = h("button", { type: "submit", class: "primary" }, "Turn on");
      replace(body,
        h("h2", { id: "account-dialog-title" }, forced ? "Set up two-factor sign-in" : "Two-factor sign-in"),
        forced ? h("p", {}, `This console asks ${me.name} for a second factor at sign-in. Set it up to go on.`) : null,
        h("p", {}, "Scan the code with an authenticator app (any that reads otpauth links), or type the key in by hand. Then enter the six digits it shows."),
        h("div", { class: "qr-pair" }, qrCanvas(made.qr),
          h("div", { class: "stack" }, h("span", { class: "label" }, "Key"), h("code", { class: "secret", tabindex: "0" }, made.secret))),
        field("Code from the app", code),
        message);
      replace(foot, leave(), save);
      onSubmit = async () => {
        if (!code.value.trim()) {
          message.textContent = "Enter the six digits the app shows.";
          code.focus();
          return;
        }
        save.disabled = true;
        try {
          const answer = await post("/session/mfa/confirm", { code: code.value.trim() });
          toast("Two-factor sign-in is on.");
          showRecovery(answer.recovery);
        } catch (error) {
          message.textContent = error.message;
          code.value = "";
          code.focus();
        } finally {
          save.disabled = false;
        }
      };
      code.focus();
    }

    function manage() {
      const code = codeInput("mfa-off-code");
      const off = h("button", { type: "submit" }, "Turn off");
      replace(body,
        h("h2", { id: "account-dialog-title" }, "Two-factor sign-in"),
        h("p", {}, `On since ${new Date(state.enabled_at * 1000).toISOString().slice(0, 10)}. ${state.recovery_left} recovery ${state.recovery_left === 1 ? "code" : "codes"} left.`),
        state.required ? h("p", { class: "muted" }, "The console's policy asks this account for it, so it stays on. An administrator can reset it if your phone is lost.")
          : field("Code, to turn it off", code),
        message);
      replace(foot, leave(), state.required ? null : off);
      onSubmit = state.required ? null : async () => {
        off.disabled = true;
        try {
          await post("/session/mfa/disable", { code: code.value.trim() });
          toast("Two-factor sign-in is off.");
          finish(true);
        } catch (error) {
          message.textContent = error.message;
          code.focus();
        } finally {
          off.disabled = false;
        }
      };
    }

    replace(dialog, form);
    dialog.oncancel = (event) => {
      if (forced) event.preventDefault();
    };
    dialog.onclose = () => {
      if (done) return;
      if (forced) {
        dialog.showModal();
      } else {
        done = true;
        resolve(false);
      }
    };
    dialog.showModal();
    if (state.enabled) manage();
    else setUp();
  });
}
