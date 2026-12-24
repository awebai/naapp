"use strict";
(() => {
  const api = window.awebConsole;
  // Who may use a credential and where, from the grant form's fields; the one
  // credential page sends the same body.
  function access(form, data) {
    const lines = (value = "") => value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    // Picked agents and entered ids both name permanent agents; the page
    // keeps them apart so the owner sees which ids were typed.
    const picked = [...form.querySelectorAll('input[name="agents"]:checked')].map(box => box.value);
    data.agents = [...picked, ...lines(data.agent_entered)];
    delete data.agent_entered;
    const methods = new FormData(form).getAll("destination_methods");
    delete data.destination_methods;
    data.destinations = lines(data.destinations).map(url => ({url, methods}));
    data.role = data.role || null;
    if (data.access === "requests") {
      for (const name of ["operation_id", "method", "url", "projection", "max_bytes", "side_effect"]) {
        data[name] = null;
      }
    } else {
      data.projection = lines(data.projection);
      data.max_bytes = Number(data.max_bytes);
    }
    for (const name of ["capacity", "window_s"]) data[name] = Number(data[name]);
    return data;
  }
  // The control a refused field is shown on: entered ids stand for "agents".
  access.control = (form, field) =>
    form.querySelector(`[name="${field === "agents" ? "agent_entered" : field}"]`);
  window.awebGrantAccess = Object.freeze(access);
  const form = document.querySelector("#role-grant, #graph-mailbox");
  if (!form) return;
  const status = document.querySelector("#form-status");
  const fields = {
    url: "Enter an exact HTTPS URL without query parameters or wildcards.",
    secret_ref: "Enter the name of an active secret in this team.",
    who: "Choose who may use this credential.",
    agents: "Pick or enter at least one member id (did:aw:…), each once.",
    access: "A sensitive credential can only be used through one exact operation.",
    destinations: "Enter HTTPS hosts and paths, one per line, and choose at least one method.",
    mailbox: "Check the mailbox object ID and email address, the Graph certificate configuration and the vault member DIDs.",
    vault_agents: "Enter one distinct vault member DID per line.",
    include_writes: "Choose whether to allow sending and replying.",
    include_archive: "Choose whether to allow moving messages to Archive.",
    role: "Enter an owner-defined role, such as secrets.role.deployers.",
    operation_id: "Enter an operation name using lowercase letters, numbers, underscores or hyphens.",
    method: "Choose a supported HTTP method.",
    projection: "Enter distinct JSON pointers, one per line, such as /status.",
    max_bytes: "Enter a response limit from 1 to 67108864 bytes.",
    side_effect: "Choose the operation’s side effect.",
    approval: "Choose the approval requirement.",
    capacity: "Enter a positive whole number of uses.",
    window_s: "Enter a positive whole number of seconds.",
  };
  form.addEventListener("input", event => {
    const control = event.target;
    if (control.matches("input,select,textarea")) {
      control.setCustomValidity("");
      control.removeAttribute("aria-invalid");
      control.removeAttribute("aria-errormessage");
    }
  });
  let submitted = false;
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (submitted) return;
    submitted = true;
    form.querySelector("button").disabled = true;
    status.textContent = "Saving your access draft…";
    const data = Object.fromEntries(new FormData(form));
    if (form.id === "graph-mailbox") {
      data.vault_agents = data.vault_agents.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
      data.include_writes = form.elements.include_writes.checked;
      data.include_archive = form.elements.include_archive.checked;
    } else {
      access(form, data);
    }
    try {
      const drafted = await api.post(form.action, data);
      const root = "/installations/" + encodeURIComponent(form.dataset.installation) + "/change-sets";
      status.dataset.state = "pending";
      status.textContent = "Access draft saved. Review it and confirm it with your passkey.";
      const link = document.createElement("a");
      link.href = root + "/" + encodeURIComponent(drafted.change_id) + "/review";
      link.textContent = "Review this draft";
      status.append(document.createTextNode(" "), link);
    } catch (error) {
      const detail = error.detail;
      if ([400, 404].includes(error.status) && detail &&
          detail.code === "grant_form_invalid" && detail.draft_created === false &&
          Object.hasOwn(fields, detail.field)) {
        const control = access.control(form, detail.field);
        status.dataset.state = "invalid";
        status.textContent = fields[detail.field];
        control.setAttribute("aria-invalid", "true");
        control.setAttribute("aria-errormessage", "form-status");
        control.setCustomValidity(fields[detail.field]);
        control.focus();
        submitted = false;
        form.querySelector("button").disabled = false;
        return;
      }
      // A lost response may follow a committed draft. Never replay automatically.
      status.dataset.state = "uncertain";
      status.textContent = "We couldn't confirm whether the draft was saved. Reload the page before drafting again.";
    }
  });
})();
