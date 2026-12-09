// Users: who may sign in to this served console, and what each may do.
//
// For administrators. Adding an account or resetting a password makes a
// one-time password, shown here once: the person chooses their own at their
// first sign-in. A role change, a disable or a reset reaches the person's open
// sessions at once. Accounts from the identity provider take their role from
// it; here they can only be disabled.
//
// Service tokens are for other programs (a SIEM, a SOAR, a CMDB) that read the
// API. A token holds a role up to analyst, never one that scans or manages; it
// is shown once, may expire, and stops working the moment it is revoked.

import { del, get, on, patch, post, put } from "../api.js";
import { roleWord } from "../account.js";
import { ago, confirm, count, dateTime, empty, field, h, problem, replace, segmented, select, toast } from "../dom.js";

const ROLE_ORDER = ["viewer", "operator", "analyst", "engineer", "admin"];

// "an operator", "an administrator", "a viewer".
function aRole(role) {
  const word = roleWord(role).toLowerCase();
  return `${/^[aeiou]/.test(word) ? "an" : "a"} ${word}`;
}

async function copy(text, node, what = "one-time password") {
  try {
    await navigator.clipboard.writeText(text);
    toast(`Copied the ${what}.`);
  } catch {
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    node.focus();
    toast(`The clipboard is not available here: the ${what} is selected, press Ctrl+C to copy it.`, "problem");
  }
}

// A service token, shown once, with how a program uses it.
function tokenBox(token, secret, onDone) {
  const code = h("code", { class: "secret", tabindex: "0", "aria-label": `Service token ${token.name}` }, secret);
  return h("div", { class: "issued stack" },
    h("p", {}, h("b", {}, `Service token ${token.name}`), ": put it in the program's settings now. It is not shown again. The program sends it as ", h("code", {}, "Authorization: Bearer <token>"), "."),
    code,
    h("div", { class: "row" },
      h("button", { type: "button", onclick: () => copy(secret, code, "token") }, "Copy"),
      h("button", { type: "button", class: "quiet", onclick: onDone }, "Done, hide it")));
}

const EXPIRY = [["30", "30 days"], ["90", "90 days"], ["365", "A year"], ["", "Until it is revoked"]];

// A one-time password, shown once, with what to do with it.
function secretBox(user, password, onDone) {
  const secret = h("code", { class: "secret", tabindex: "0", "aria-label": `One-time password for ${user.name}` }, password);
  return h("div", { class: "issued stack" },
    h("p", {}, h("b", {}, `One-time password for ${user.name}`), ": give it to them in person or over a channel you trust. It works once; they choose their own password when they sign in. It is not shown again."),
    secret,
    h("div", { class: "row" },
      h("button", { type: "button", onclick: () => copy(password, secret) }, "Copy"),
      h("button", { type: "button", class: "quiet", onclick: onDone }, "Done, hide it")));
}

export default {
  id: "users",
  title: "Users",
  needs: "manage",
  accounts: true, // a served console only: the desktop window is the person at its keyboard
  mount(root, { me }) {
    const view = { users: [], tokens: [] };
    const offs = [];
    const roles = me.roles ?? [];
    const words = Object.fromEntries(roles.map((r) => [r.role, r.words]));

    const figures = h("div", { class: "figures" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Users"),
        h("p", {}, "Who may sign in to this console, and what each may do. A change reaches the person's open sessions at once.")),
      figures));

    const list = h("div");
    const issued = h("div", { "aria-live": "polite" });
    const name = h("input", { id: "user-name", maxlength: "64", placeholder: "e.g. ana.garcia", autocomplete: "off", spellcheck: "false", autocapitalize: "none" });
    const role = select(ROLE_ORDER.map((r) => [r, roleWord(r)]), "operator", { id: "user-role" });
    const roleHint = h("span", { class: "hint" });
    const add = h("button", { type: "button", class: "primary" }, "Add the account");
    const added = h("div", { "aria-live": "polite" });
    const tokenList = h("div");
    const tokenIssued = h("div", { "aria-live": "polite" });
    const tokenName = h("input", { id: "token-name", maxlength: "64", placeholder: "e.g. siem", autocomplete: "off", spellcheck: "false", autocapitalize: "none" });
    const tokenRoles = me.token_roles ?? ["viewer", "operator", "analyst"];
    const tokenRole = select(tokenRoles.map((r) => [r, roleWord(r)]), "viewer", { id: "token-role" });
    const tokenDays = select(EXPIRY, "90", { id: "token-days" });
    const addToken = h("button", { type: "button" }, "Make the token");
    const policyBox = h("div");
    const POLICIES = [["off", "Nobody"], ["managers", "Administrators"], ["everyone", "Everyone"]];
    const POLICY_WORDS = {
      off: "Each person may turn on two-factor sign-in for themselves.",
      managers: "Administrators must set up an authenticator app before they can do anything.",
      everyone: "Everyone with a password here must set up an authenticator app before they can do anything.",
    };

    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "users-list" },
          h("div", { class: "plate-head" }, h("h3", { id: "users-list" }, "Accounts")),
          issued, list),
        h("section", { class: "plate", "aria-labelledby": "users-tokens" },
          h("div", { class: "plate-head" }, h("h3", { id: "users-tokens" }, "Service tokens"),
            h("span", { class: "hint" }, "For programs that read the API: never a scan, never accounts")),
          tokenIssued, tokenList)),
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "users-add" },
          h("div", { class: "plate-head" }, h("h3", { id: "users-add" }, "Add an account")),
          h("div", { class: "stack" },
            field("Account name", name, "Letters, digits, dot, dash, underscore and @"),
            h("label", { class: "field" }, h("span", {}, "Role"), role, roleHint),
            h("div", { class: "row" }, add),
            added)),
        h("section", { class: "plate", "aria-labelledby": "users-token-add" },
          h("div", { class: "plate-head" }, h("h3", { id: "users-token-add" }, "Make a service token")),
          h("div", { class: "stack" },
            field("What it is for", tokenName, "A name you will recognise in the audit log, e.g. siem or cmdb"),
            h("label", { class: "field" }, h("span", {}, "Role"), tokenRole),
            h("label", { class: "field" }, h("span", {}, "Lasts"), tokenDays),
            h("div", { class: "row" }, addToken))),
        h("section", { class: "plate", "aria-labelledby": "users-mfa" },
          h("div", { class: "plate-head" }, h("h3", { id: "users-mfa" }, "Two-factor sign-in")),
          h("div", { class: "stack" }, h("p", { class: "muted" }, "An authenticator app's six-digit code after the password. Accounts that sign in through the identity provider use its own."), policyBox)),
        h("section", { class: "plate", "aria-labelledby": "users-roles" },
          h("div", { class: "plate-head" }, h("h3", { id: "users-roles" }, "Roles")),
          h("dl", { class: "facts roles" },
            roles.map((r) => [h("dt", {}, roleWord(r.role)), h("dd", {}, r.words)]))))));

    const showRoleHint = () => {
      roleHint.textContent = words[role.value] ?? "";
    };
    role.addEventListener("change", showRoleHint);
    showRoleHint();

    // -- drawing ------------------------------------------------------------------
    function drawFigures() {
      const enabled = view.users.filter((u) => !u.disabled_at);
      const signedIn = view.users.reduce((sum, u) => sum + (u.signed_in ?? 0), 0);
      const admins = enabled.filter((u) => u.role === "admin").length;
      replace(figures,
        h("div", {}, h("span", { class: "figure" }, count(enabled.length)), h("span", { class: "label" }, "Enabled accounts")),
        h("div", {}, h("span", { class: "figure" }, count(signedIn)), h("span", { class: "label" }, "Sessions open")),
        h("div", {}, h("span", { class: "figure" }, count(admins)), h("span", { class: "label" }, admins === 1 ? "Administrator" : "Administrators")));
    }

    function stateText(u) {
      if (u.disabled_at) return h("span", { class: "error-text" }, `Disabled ${dateTime(u.disabled_at)} UTC${u.disabled_by ? ` by ${u.disabled_by}` : ""}`);
      if (u.must_change) return h("span", { class: "muted" }, "Has not chosen a password yet");
      if (u.source === "local" && view.policy !== "off" && !u.mfa && (view.policy === "everyone" || u.role === "admin")) {
        return h("span", { class: "muted" }, "Has not set up two-factor sign-in yet");
      }
      return u.signed_in ? `Signed in (${count(u.signed_in)})` : "Enabled";
    }

    function roleCell(u, about) {
      if (u.source === "sso") {
        return h("span", { title: "Set by the identity provider at each sign-in" }, roleWord(u.role), h("div", { class: "hint" }, "from the identity provider"));
      }
      const picker = select(ROLE_ORDER.map((r) => [r, roleWord(r)]), u.role, { class: "small-select", "aria-describedby": about, "aria-label": `Role of ${u.name}`, dataset: { focus: `role-${u.id}` } });
      picker.addEventListener("change", () => changeRole(u, picker));
      return picker;
    }

    function draw() {
      drawFigures();
      if (!view.users.length) {
        replace(list, empty("No accounts yet", "Add the first one on the right. You are signed in with the launch link, which stays the way back in for whoever can read the server's output."));
        return;
      }
      const focus = list.contains(document.activeElement) ? document.activeElement.dataset.focus : undefined;
      const rows = view.users.map((u) => {
        const about = `user-${u.id}-name`;
        const mine = u.id === me.user_id;
        return h("tr", { class: u.disabled_at ? "retired" : "" },
          h("td", {},
            h("span", { class: "alarm-route", id: about }, u.name, mine ? h("span", { class: "muted" }, " (you)") : null),
            u.display && u.display !== u.name ? h("div", { class: "hint" }, u.display) : null),
          h("td", {}, roleCell(u, about)),
          h("td", {}, u.source === "sso" ? "Identity provider" : u.mfa ? "Password and code" : "Password"),
          h("td", { title: u.last_login ? `${dateTime(u.last_login)} UTC` : "" }, u.last_login ? ago(u.last_login) : "Never"),
          h("td", {}, stateText(u)),
          h("td", { class: "row-actions" },
            u.source === "local" ? h("button", { type: "button", class: "small", "aria-describedby": about, dataset: { focus: `reset-${u.id}` }, onclick: () => reset(u) }, "Reset password") : null,
            u.source === "local" && u.mfa ? h("button", { type: "button", class: "small quiet", "aria-describedby": about, dataset: { focus: `mfa-${u.id}` }, onclick: () => resetMfa(u) }, "Reset two-factor") : null,
            u.signed_in && !mine ? h("button", { type: "button", class: "small quiet", "aria-describedby": about, dataset: { focus: `out-${u.id}` }, onclick: () => signOutEverywhere(u) }, "Sign out") : null,
            h("button", { type: "button", class: "small quiet", "aria-describedby": about, dataset: { focus: `toggle-${u.id}` }, onclick: () => setDisabled(u, !u.disabled_at) }, u.disabled_at ? "Enable" : "Disable")));
      });
      replace(list, h("div", { class: "table-wrap" }, h("table", {},
        h("caption", { class: "visually-hidden" }, "Accounts"),
        h("thead", {}, h("tr", {},
          ["Name", "Role", "Signs in with", "Last sign-in", "State"].map((t) => h("th", { scope: "col" }, t)),
          h("th", { scope: "col" }, h("span", { class: "visually-hidden" }, "Actions")))),
        h("tbody", {}, rows))));
      if (focus) list.querySelector(`[data-focus="${CSS.escape(focus)}"]`)?.focus();
    }

    function tokenState(t) {
      if (t.state === "revoked") return h("span", { class: "error-text" }, `Revoked ${dateTime(t.revoked_at)} UTC${t.revoked_by ? ` by ${t.revoked_by}` : ""}`);
      if (t.state === "expired") return h("span", { class: "muted" }, `Expired ${dateTime(t.expires_at)} UTC`);
      return t.expires_at ? `Active until ${dateTime(t.expires_at)} UTC` : "Active, no expiry";
    }

    function drawTokens() {
      if (!view.tokens.length) {
        replace(tokenList, h("p", { class: "muted" }, "None. A token lets a program such as a SIEM read alarms and the inventory without anyone's account."));
        return;
      }
      const rows = view.tokens.map((t) => {
        const about = `token-${t.id}-name`;
        return h("tr", { class: t.state === "active" ? "" : "retired" },
          h("td", {}, h("span", { class: "alarm-route", id: about }, t.name), h("div", { class: "hint mono" }, `${t.hint}…`)),
          h("td", {}, roleWord(t.role)),
          h("td", { title: t.last_used ? `${dateTime(t.last_used)} UTC` : "" }, t.last_used ? [ago(t.last_used), t.last_remote ? h("div", { class: "hint" }, `from ${t.last_remote}`) : null] : "Never"),
          h("td", {}, tokenState(t), h("div", { class: "hint" }, `made by ${t.created_by}`)),
          h("td", { class: "row-actions" },
            t.state === "active" ? h("button", { type: "button", class: "small quiet", "aria-describedby": about, onclick: () => revokeToken(t) }, "Revoke") : null));
      });
      replace(tokenList, h("div", { class: "table-wrap" }, h("table", {},
        h("caption", { class: "visually-hidden" }, "Service tokens"),
        h("thead", {}, h("tr", {},
          ["Name", "Role", "Last used", "State"].map((label) => h("th", { scope: "col" }, label)),
          h("th", { scope: "col" }, h("span", { class: "visually-hidden" }, "Actions")))),
        h("tbody", {}, rows))));
    }

    function drawPolicy() {
      const hint = h("p", { class: "hint" }, POLICY_WORDS[view.policy] ?? "");
      replace(policyBox,
        h("div", { class: "field" }, h("span", { id: "mfa-policy-label" }, "Required of"),
          segmented(POLICIES, view.policy, setPolicy, "Two-factor sign-in required of")),
        hint);
    }

    async function setPolicy(policy) {
      try {
        ({ policy: view.policy } = await put("/mfa/policy", { policy }));
        toast(policy === "off" ? "Two-factor sign-in is up to each person." : `Two-factor sign-in is required of ${policy === "everyone" ? "everyone" : "administrators"}.`);
      } catch (error) {
        problem(error);
      }
      drawPolicy();
      draw();
    }

    async function resetMfa(u) {
      const ok = await confirm({
        title: `Reset ${u.name}'s two-factor sign-in?`,
        body: h("p", {}, `For a lost phone. ${u.name}'s authenticator app and recovery codes stop working, and any session they have open ends now. They sign in with their password and set it up again.`),
        confirmLabel: "Reset two-factor",
      });
      if (!ok) return;
      try {
        await post(`/users/${u.id}/mfa/reset`);
        toast(`${u.name}'s two-factor sign-in is reset.`);
      } catch (error) {
        problem(error);
      }
      load();
    }

    async function load() {
      try {
        [view.users, view.tokens, { policy: view.policy }] = await Promise.all([get("/users"), get("/tokens"), get("/mfa/policy")]);
        drawPolicy();
        draw();
        drawTokens();
      } catch (error) {
        problem(error);
      }
    }

    // -- actions ------------------------------------------------------------------------
    async function changeRole(u, picker) {
      const chosen = picker.value;
      const ok = await confirm({
        title: `Make ${u.name} ${aRole(chosen)}?`,
        body: h("div", { class: "stack" },
          h("p", {}, words[chosen] ?? ""),
          h("p", { class: "muted" }, `Now: ${roleWord(u.role)}. The change reaches ${u.name}'s open sessions at once and is recorded in the audit log.`)),
        confirmLabel: "Change the role",
      });
      if (!ok) {
        picker.value = u.role;
        return;
      }
      try {
        const user = await patch(`/users/${u.id}`, { role: chosen });
        toast(`${user.name} is now ${roleWord(user.role).toLowerCase()}.`);
      } catch (error) {
        picker.value = u.role;
        problem(error);
      }
      load();
    }

    async function setDisabled(u, disabled) {
      if (disabled) {
        const mine = u.id === me.user_id;
        const ok = await confirm({
          title: `Disable ${u.name}?`,
          body: h("p", {}, mine
            ? "This is your own account: you are signed out now and cannot sign in again until another administrator enables it."
            : `${u.name} is signed out now and cannot sign in until the account is enabled again. Nothing they did is removed.`),
          confirmLabel: "Disable",
        });
        if (!ok) return;
      }
      try {
        const user = await patch(`/users/${u.id}`, { disabled });
        toast(disabled ? `${user.name} is disabled.` : `${user.name} is enabled.`);
      } catch (error) {
        problem(error);
      }
      load();
    }

    async function reset(u) {
      const ok = await confirm({
        title: `Reset ${u.name}'s password?`,
        body: h("p", {}, `${u.name} gets a new one-time password, and any session they have open ends now. Their old password stops working.`),
        confirmLabel: "Reset password",
      });
      if (!ok) return;
      try {
        const answer = await post(`/users/${u.id}/password`);
        replace(issued, secretBox(answer.user, answer.password, () => replace(issued)));
        issued.querySelector(".secret")?.focus();
      } catch (error) {
        problem(error);
      }
      load();
    }

    async function signOutEverywhere(u) {
      try {
        const { closed } = await del(`/users/${u.id}/sessions`);
        toast(`${u.name} is signed out (${count(closed)} ${closed === 1 ? "session" : "sessions"}).`);
      } catch (error) {
        problem(error);
      }
      load();
    }

    async function addAccount() {
      const wanted = name.value.trim();
      if (!wanted) {
        name.setAttribute("aria-invalid", "true");
        name.focus();
        return;
      }
      name.removeAttribute("aria-invalid");
      add.disabled = true;
      try {
        const answer = await post("/users", { name: wanted, role: role.value });
        name.value = "";
        replace(added, secretBox(answer.user, answer.password, () => replace(added)));
        added.querySelector(".secret")?.focus();
        load();
      } catch (error) {
        name.setAttribute("aria-invalid", "true");
        problem(error);
      } finally {
        add.disabled = false;
      }
    }

    async function makeToken() {
      const wanted = tokenName.value.trim();
      if (!wanted) {
        tokenName.setAttribute("aria-invalid", "true");
        tokenName.focus();
        return;
      }
      tokenName.removeAttribute("aria-invalid");
      addToken.disabled = true;
      try {
        const answer = await post("/tokens", { name: wanted, role: tokenRole.value, days: tokenDays.value ? Number(tokenDays.value) : null });
        tokenName.value = "";
        replace(tokenIssued, tokenBox(answer.token, answer.secret, () => replace(tokenIssued)));
        tokenIssued.querySelector(".secret")?.focus();
        load();
      } catch (error) {
        tokenName.setAttribute("aria-invalid", "true");
        problem(error);
      } finally {
        addToken.disabled = false;
      }
    }

    async function revokeToken(t) {
      const ok = await confirm({
        title: `Revoke the token ${t.name}?`,
        body: h("p", {}, "Any program using it is refused from now on, its open event stream included. This cannot be undone: make a new token if it is needed again."),
        confirmLabel: "Revoke",
      });
      if (!ok) return;
      try {
        await del(`/tokens/${t.id}`);
        toast(`The token ${t.name} is revoked.`);
      } catch (error) {
        problem(error);
      }
      load();
    }

    addToken.addEventListener("click", makeToken);
    tokenName.addEventListener("keydown", (event) => {
      if (event.key === "Enter") makeToken();
    });
    add.addEventListener("click", addAccount);
    name.addEventListener("keydown", (event) => {
      if (event.key === "Enter") addAccount();
    });

    offs.push(on("users", load), on("resync", load));
    load();
    return () => offs.forEach((off) => off());
  },
};
