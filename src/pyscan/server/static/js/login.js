// Signing in to a served console.
//
// This page is the one thing a browser that is not signed in may load, so it
// imports nothing else. The password goes to the console in a JSON body, never
// in a URL; the console answers with a session cookie and the page moves on to
// the console, which then has its own key for the API.

const form = document.getElementById("signin");
const name = document.getElementById("signin-name");
const password = document.getElementById("signin-password");
const message = document.getElementById("signin-message");
const submit = form.querySelector('button[type="submit"]');
const sso = document.getElementById("signin-sso");
const ssoLink = document.getElementById("signin-sso-link");

function say(text, field = null) {
  message.textContent = text;
  for (const input of [name, password]) input.removeAttribute("aria-invalid");
  if (field) {
    field.setAttribute("aria-invalid", "true");
    field.focus();
  }
}

async function offer() {
  try {
    const response = await fetch("/api/v1/session/options", { credentials: "same-origin" });
    if (!response.ok) return;
    const options = await response.json();
    if (typeof options.sso === "string" && options.sso) {
      ssoLink.textContent = `Sign in with ${options.sso}`;
      sso.hidden = false;
    }
  } catch {
    // The form still works; the console answers when it is asked.
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!name.value.trim()) return say("Enter your account name.", name);
  if (!password.value) return say("Enter your password.", password);
  submit.disabled = true;
  say("");
  try {
    const response = await fetch("/api/v1/session", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name.value.trim(), password: password.value }),
    });
    if (response.status === 201) {
      window.location.replace("/");
      return;
    }
    const body = await response.json().catch(() => null);
    password.value = "";
    say(typeof body?.detail === "string" ? body.detail : `The console answered ${response.status}.`, password);
  } catch {
    say("The console is not answering. Is pyscan still running?");
  } finally {
    submit.disabled = false;
  }
});

offer();
