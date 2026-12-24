"use strict";

(async () => {
  const api = window.awebConsole;
  const status = document.querySelector("#form-status");
  let token = new URLSearchParams(window.location.hash.slice(1)).get("token") || "";
  // Strip the personal locator immediately; keep it only in this transient closure.
  if (window.location.hash) history.replaceState(null, "", window.location.pathname + window.location.search);
  const actions = document.querySelector("[data-console-scope]");

  if (document.querySelector("[data-approval-entry]") && token) {
    const pages = Object.freeze({
      change_set: "/approvals", use: "/use-approvals", run: "/run-approvals",
      reconciliation_control: "/reconciliation-approvals",
    });
    try {
      const route = await api.post("/approvals/dispatch", {token});
      if (!route || Object.keys(route).sort().join(",") !== "kind,path" ||
          !Object.hasOwn(pages, route.kind) || route.path !== pages[route.kind]) {
        throw new Error("Approval unavailable");
      }
      if (route.kind !== "change_set") {
        const fragment = "#token=" + encodeURIComponent(token);
        token = "";
        location.replace(route.path + fragment);
        return;
      }
    } catch {
      token = "";
      status.textContent = "This approval link is unavailable. Open the link sent to you.";
      return;
    }
  }

  function inlineLogin() {
    const existing = document.querySelector("#approval-login");
    if (existing) return existing;
    const prompt = document.querySelector("#console-reauth-notice");
    const form = document.createElement("form");
    form.id = "approval-login";
    form.method = "post";
    form.action = "/login";
    const button = document.createElement("button");
    button.type = "submit";
    button.disabled = true;
    button.textContent = "Sign in with your passkey";
    const feedback = document.createElement("p");
    feedback.setAttribute("role", "status");
    form.append(button, feedback);
    prompt.append(form);
    document.querySelector("#console-reauth").hidden = true;
    return form;
  }

  function offerSignIn(login) {
    const button = login.querySelector("button");
    const feedback = login.querySelector("p") || status;
    button.disabled = true;
    if (!token) {
      feedback.textContent = "Open the approval link sent to your registered contact.";
      return;
    }
    api.post("/approvals/sign-in", {token}).then(locator => {
      const scope = locator.scope;
      login.addEventListener("submit", async event => {
        event.preventDefault();
        button.disabled = true;
        try {
          const options = await api.post("/login/options", {scope});
          const assertion = await api.assertion(options);
          const signedIn = await api.post("/login", {scope, assertion});
          if (typeof signedIn.csrf_token !== "string" || !signedIn.csrf_token) throw new Error("Sign-in incomplete");
          sessionStorage.setItem(api.csrfKey, signedIn.csrf_token);
          // A hash-only navigation keeps the old document. Fetch it anew with S4.
          history.replaceState(null, "", "/approvals#token=" + encodeURIComponent(token));
          window.location.reload();
        } catch {
          feedback.textContent = "Sign-in could not be completed. Try your passkey again.";
          button.disabled = false;
        }
      });
      button.disabled = false;
    }).catch(() => {
      token = "";
      feedback.textContent = "This approval link is unavailable. Open the link sent to you.";
    });
  }

  const login = document.querySelector("#approval-login");
  if (login || (actions && actions.hidden && token && document.querySelector("#confirm-change"))) {
    offerSignIn(login || inlineLogin());
    return;
  }
  const tokenForm = document.querySelector("#backend-token");
  if (tokenForm) tokenForm.addEventListener("submit", async event => {
    event.preventDefault();
    const input = document.querySelector("#service-account-token");
    const button = tokenForm.querySelector("button");
    let value = input.value;
    input.value = "";
    button.disabled = true;
    status.textContent = "Saving your draft…";
    try {
      const staged = await api.post(tokenForm.action, {value});
      value = "";
      const root = "/installations/" + encodeURIComponent(tokenForm.dataset.installation) + "/change-sets";
      const drafted = await api.post(root, {
        changes: [{kind: "backend_credential", op: "create", ref: "onepassword", after: staged}],
        sealed: [{secret_id: staged.credential_id, version: staged.version}],
        reason: "Connect the team's 1Password service account",
      });
      status.textContent = "Draft saved. Review it and confirm it with your passkey.";
      status.dataset.state = "pending";
      const link = document.createElement("a");
      link.href = root + "/" + encodeURIComponent(drafted.change_id) + "/review";
      link.textContent = "Review this draft";
      status.append(document.createTextNode(" "), link);
    } catch {
      status.textContent = "The draft could not be saved. Check your sign-in and enter the token again.";
    } finally {
      value = "";
      input.value = "";
      button.disabled = false;
    }
  });

  function secretControls(form) {
    const control = name => form.elements.namedItem(name);
    const read = name => control(name).value;
    const kindControls = form.querySelectorAll("fieldset[data-kind]");
    function selectKind() {
      for (const fields of kindControls) {
        fields.hidden = Boolean(control("kind")) && fields.dataset.kind !== read("kind");
        if (fields.hidden) for (const input of fields.querySelectorAll("[data-value]")) input.value = "";
        fields.disabled = fields.hidden;
      }
    }
    control("kind")?.addEventListener("change", selectKind);
    selectKind();
    control("approve_only")?.addEventListener("change", () => {
      if (control("approve_only").checked) control("sensitivity").value = "sensitive";
    });
    control("sensitivity")?.addEventListener("change", () => {
      if (read("sensitivity") === "standard") control("approve_only").checked = false;
    });
    const selected = () => [...kindControls].find(fields => !fields.disabled);
    const record = backend => ({
      v: 1, secret_id: read("secret_id"), ref: read("ref"), description: read("description"),
      kind: read("kind"), kind_params: Object.fromEntries(
        [...selected().querySelectorAll("[data-param]")].map(input => [input.dataset.param, input.value])
      ),
      sensitivity: read("sensitivity"), approve_only: control("approve_only").checked, backend,
    });
    return {control, read, selected, record};
  }

  const nativeForm = document.querySelector("#native-secret");
  if (nativeForm) {
    const {control, read, selected, record} = secretControls(nativeForm);
    const button = nativeForm.querySelector("button");
    const feedback = document.querySelector("#native-status");
    const source = nativeForm.querySelector("[data-certificate-source]");
    if (source) {
      const imported = nativeForm.querySelector("[data-certificate-import]");
      const instructions = nativeForm.querySelector("[data-certificate-generate]");
      const selectSource = () => {
        const importing = source.value === "import";
        imported.hidden = imported.disabled = !importing;
        instructions.hidden = importing;
        if (!importing) for (const input of imported.querySelectorAll("[data-value]")) input.value = "";
      };
      source.addEventListener("change", selectSource);
      selectSource();
    }
    nativeForm.addEventListener("submit", async event => {
      event.preventDefault();
      if (button.disabled) return;
      button.disabled = true;
      const section = selected();
      const fields = [...section.querySelectorAll("[data-value]:enabled")];
      const secret = control("secret_id") ? record("native") : null;
      const reason = read("reason") || "Save a native secret value";
      let value = Object.fromEntries(
        fields
          .map(input => [input.dataset.value, input.type === "file" ? input.files[0] : input.value])
          .filter(([name, entry]) => entry || name === "username")
      );
      const generateCertificate = section.contains(source) && source.value === "generate";
      if (generateCertificate) value.generate_certificate = true;
      for (const input of nativeForm.querySelectorAll("[data-value]")) input.value = "";
      feedback.textContent = "Saving your draft…";
      try {
        for (const field of fields) {
          const name = field.dataset.value;
          const entry = value[name];
          if (entry instanceof File) {
            if (entry.size > Number(field.dataset.maxBytes)) {
              feedback.textContent = "The private key file is too large. Choose a PEM key file.";
              button.disabled = false;
              return;
            }
            value[name] = await entry.text();
          }
        }
        const pending = api.post(nativeForm.action, {
          ...(secret ? {secret} : {}),
          value, reason,
        });
        value = null;
        const receipt = await pending;
        const timestamp = new Date(receipt.created_at).toLocaleString();
        feedback.textContent = "Version " + receipt.version + " sealed at " + timestamp + ". "
          + (generateCertificate
            ? "Register this public certificate before confirming the draft on its review page."
            : "Review the draft and confirm it with your passkey.");
        const review = document.createElement("a");
        review.href = "/installations/" + encodeURIComponent(nativeForm.dataset.installation)
          + "/change-sets/" + encodeURIComponent(receipt.change_id) + "/review";
        review.textContent = "Review this draft";
        feedback.append(document.createTextNode(" "), review);
        if (generateCertificate) {
          document.querySelector("#native-fingerprint").textContent =
            "SHA-256 fingerprint: " + receipt.certificate_sha256;
          document.querySelector("#native-certificate-download").href = URL.createObjectURL(
            new Blob([receipt.certificate_pem], {type: "application/x-pem-file"})
          );
          document.querySelector("#native-certificate").hidden = false;
        }
      } catch (error) {
        feedback.textContent = error.status === 400
          ? "Check the fields for this authentication kind and enter the value again."
          : "The draft could not be saved. Check your sign-in before trying again.";
        button.disabled = false;
      } finally {
        value = null;
        for (const input of nativeForm.querySelectorAll("[data-value]")) input.value = "";
      }
    });
  }

  // Pick vault, item and fields by name; only names and IDs are ever returned.
  function onePasswordPicker(form) {
    const vault = form.elements.namedItem("vault_id");
    const item = form.elements.namedItem("item_id");
    const fieldSelects = () => form.querySelectorAll("select[data-field]");
    const browse = body => api.post(form.dataset.browse, body);
    function fill(select, choices, empty) {
      select.replaceChildren(new Option(empty, ""));
      for (const choice of choices) select.append(new Option(choice.title, choice.id));
    }
    function unreadable() {
      status.textContent = "Your 1Password could not be read. Check the connected service account, then reload this page.";
    }
    function clearFields(text) {
      for (const select of fieldSelects()) fill(select, [], text);
    }
    browse({}).then(found => {
      fill(vault, found.vaults, found.vaults.length ? "Choose a vault" : "The service account has no vaults");
    }, unreadable);
    vault.addEventListener("change", async () => {
      fill(item, [], vault.value ? "Loading items…" : "Choose a vault first");
      item.disabled = true;
      clearFields("Choose an item first");
      if (!vault.value) return;
      try {
        const found = await browse({vault_id: vault.value});
        fill(item, found.items, found.items.length ? "Choose an item" : "This vault has no items");
        item.disabled = false;
      } catch {
        unreadable();
      }
    });
    item.addEventListener("change", async () => {
      clearFields(item.value ? "Loading fields…" : "Choose an item first");
      if (!item.value) return;
      try {
        const found = await browse({vault_id: vault.value, item_id: item.value});
        for (const select of fieldSelects()) {
          fill(select, found.fields, select.required ? "Choose a field" : "Not used");
        }
      } catch {
        unreadable();
      }
    });
  }

  const referenceForm = document.querySelector("#onepassword-reference");
  if (referenceForm) {
    const {read, selected, record} = secretControls(referenceForm);
    onePasswordPicker(referenceForm);
    let submitted = false;
    referenceForm.addEventListener("submit", async event => {
      event.preventDefault();
      if (submitted) return;
      submitted = true;
      referenceForm.querySelector("button").disabled = true;
      status.textContent = "Checking the item reference…";
      const fields = Object.fromEntries(
        [...selected().querySelectorAll("[data-field]")].filter(input => input.value)
          .map(input => [input.dataset.field, input.value])
      );
      const secret = record("onepassword");
      try {
        const staged = await api.post(referenceForm.action, {
          secret, reference: {vault_id: read("vault_id"), item_id: read("item_id"), fields},
          credential_version: Number(read("credential_version")),
        });
        const root = "/installations/" + encodeURIComponent(referenceForm.dataset.installation) + "/change-sets";
        const drafted = await api.post(root, {
          changes: [
            {kind: "secret", op: "create", ref: secret.ref, after: secret},
            {kind: "onepassword_binding", op: "create", ref: staged.secret_id, after: staged},
          ],
          sealed: [{secret_id: staged.secret_id, version: staged.version}],
          reason: read("reason") || "Link a 1Password item",
        });
        status.dataset.state = "pending";
        status.textContent = "Reference draft saved. Review it and confirm it with your passkey.";
        const link = document.createElement("a");
        link.href = root + "/" + encodeURIComponent(drafted.change_id) + "/review";
        link.textContent = "Review this draft";
        status.append(document.createTextNode(" "), link);
        location.assign(link.href);
      } catch {
        // A lost response can follow a committed inert stage or draft. Never
        // retry automatically or persist the request for a later replay.
        status.textContent = "The reference could not be saved. Check your sign-in before trying again.";
      }
    });
  }

  // The one page: a credential, its value, where and who, drafted as one change
  // and shown frozen below, to be confirmed here with the owner's passkey.
  const credentialPage = document.querySelector("#credential-page");
  if (credentialPage) {
    const page = credentialPage;
    const {control, read, record} = secretControls(page);
    const backend = () => page.querySelector('input[name="backend"]:checked').value;
    function selectBackend() {
      for (const area of page.querySelectorAll("fieldset[data-backend]")) {
        area.hidden = area.disabled = area.dataset.backend !== backend();
      }
    }
    for (const choice of page.querySelectorAll('input[name="backend"]')) {
      choice.addEventListener("change", selectBackend);
    }
    selectBackend();
    if (page.dataset.credentialVersion) onePasswordPicker(page);
    // A sensitive credential takes exact operations, is offered to named agents
    // first and suggests a person approves each use (design s.4).
    control("sensitivity").addEventListener("change", () => {
      const sensitive = read("sensitivity") === "sensitive";
      page.querySelector(`input[name="access"][value="${sensitive ? "operation" : "requests"}"]`).checked = true;
      page.querySelector(`input[name="who"][value="${sensitive ? "agents" : "team"}"]`).checked = true;
      control("approval").value = sensitive ? "per_use" : "none";
    });
    const active = () => page.querySelector(
      `fieldset[data-backend="${backend()}"] fieldset[data-kind="${read("kind")}"]`
    );
    let submitted = false;
    page.addEventListener("submit", async event => {
      event.preventDefault();
      if (submitted) return;
      submitted = true;
      const button = page.querySelector('button[type="submit"]');
      button.disabled = true;
      status.removeAttribute("data-state");
      const onePassword = backend() === "onepassword";
      const section = active();
      const secret = record(onePassword ? "onepassword" : "native");
      secret.kind_params = Object.fromEntries(
        [...section.querySelectorAll("[data-param]")].map(input => [input.dataset.param, input.value])
      );
      const data = window.awebGrantAccess(page, Object.fromEntries(new FormData(page)));
      const body = {
        secret, value: null, binding: null, reason: read("reason") || "Add the " + secret.ref + " credential",
      };
      for (const name of [
        "who", "agents", "role", "access", "destinations", "operation_id", "method", "url",
        "projection", "max_bytes", "side_effect", "approval", "capacity", "window_s",
      ]) body[name] = data[name];
      try {
        if (onePassword) {
          status.textContent = "Checking the 1Password item…";
          const fields = Object.fromEntries(
            [...section.querySelectorAll("[data-field]")].filter(input => input.value)
              .map(input => [input.dataset.field, input.value])
          );
          body.binding = await api.post(page.dataset.reference, {
            secret, reference: {vault_id: read("vault_id"), item_id: read("item_id"), fields},
            credential_version: Number(page.dataset.credentialVersion),
          });
        } else {
          body.value = Object.fromEntries(
            [...section.querySelectorAll("[data-value]")]
              .map(input => [input.dataset.value, input.value])
              .filter(([name, entry]) => entry || name === "username")
          );
        }
        for (const input of page.querySelectorAll("[data-value]")) input.value = "";
        status.textContent = "Saving your change…";
        const drafted = await api.post(page.dataset.draft, body);
        body.value = null;
        const path = "/installations/" + encodeURIComponent(page.dataset.installation)
          + "/change-sets/" + encodeURIComponent(drafted.change_id);
        const frozen = await fetch(path, {credentials: "same-origin", headers: {Accept: "application/json"}});
        if (!frozen.ok) throw new Error("unreadable draft");
        page.hidden = true;
        status.textContent = "";
        document.querySelector("#credential-review").hidden = false;
        document.dispatchEvent(new CustomEvent("aweb:frozen", {detail: await frozen.json()}));
      } catch (error) {
        body.value = null;
        const detail = error.detail;
        if (error.status === 400 && detail && detail.field) {
          const control = page.querySelector(`[name="${detail.field === "agents" ? "agent_entered" : detail.field}"]`);
          status.dataset.state = "invalid";
          status.textContent = "Check this field: " + (control?.labels?.[0]?.textContent || detail.field) + ".";
          control?.setAttribute("aria-invalid", "true");
          control?.focus();
          submitted = false;
          button.disabled = false;
          return;
        }
        // A lost response may follow a committed draft. Never replay automatically.
        status.dataset.state = "uncertain";
        status.textContent = "We couldn't confirm whether the change was saved. Reload the page before trying again.";
      }
    });
  }

  const confirm = document.querySelector("#confirm-change");
  if (!confirm) return;
  // The one page hands the review its frozen change once it is drafted.
  document.addEventListener("aweb:frozen", event => render(event.detail));
  let frozen;
  let decided = false;
  let inPlace = false;
  let root;

  function fact(name, value) {
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = name;
    description.textContent = String(value);
    document.querySelector("#change-facts").append(term, description);
  }

  function render(projection) {
    frozen = projection;
    const change = projection.change;
    root = "/installations/" + encodeURIComponent(change.installation_id) + "/change-sets/" + encodeURIComponent(change.change_id);
    fact("Team", change.team_id);
    fact("Expires", new Date(change.expires_at).toLocaleString(undefined, {dateStyle: "medium", timeStyle: "long"}));
    document.querySelector("#backend-replacement-notice").hidden = !change.changes.some(item => item.kind === "backend_credential");
    for (const item of change.changes) {
      fact("Change", item.kind.replaceAll("_", " ") + " · " + item.op + " · " + item.ref);
      if (item.kind === "backend_credential") {
        fact("Service-account token version", item.after.version);
      } else {
        for (const [name, value] of Object.entries(item.after)) {
          if (name === "v" || (item.kind === "operation" && name === "outcome_unknown_retry")) continue;
          fact(name.replaceAll("_", " "), typeof value === "object" ? JSON.stringify(value, null, 2) : value);
        }
        if (item.kind === "operation") {
          const retry = item.after.outcome_unknown_retry;
          if (retry == null) {
            fact("Unknown outcome", "Manual settlement only, with a fresh owner passkey approval.");
          } else {
            fact("Unknown outcome", "Automatically repeat once after " + retry.delay_s + (retry.delay_s === 1 ? " second" : " seconds") + ". If the outcome remains unknown, settle manually with a fresh owner passkey approval.");
            if (retry.upstream_honours_idempotency_key) {
              fact("Owner-asserted upstream guarantee", "The upstream honours the " + item.after.idempotency.header + " header. A wrong assertion can duplicate an effect.");
            } else {
              fact("Repeat safety", "This operation is declared to have no side effect.");
            }
          }
        }
      }
    }
    document.querySelector("#change-reason").textContent = change.reason;
    document.querySelector("#change-summary").hidden = false;
    document.querySelector("#change-summary").dataset.state = projection.state;
    decided = projection.approval_state === "approved" && projection.can_confirm;
    // Your own draft is confirmed here; another owner's arrives by its mailed link.
    inPlace = !token && projection.in_place === true;
    const pending = projection.approval_state === "pending" && (Boolean(token) || inPlace);
    confirm.disabled = projection.state !== "pending" || (!decided && !pending);
    confirm.hidden = projection.state !== "pending";
    confirm.textContent = decided ? "Apply the approved change" : "Confirm with your passkey";
    const expires = new Date(change.expires_at).toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"});
    // A draft that cannot be confirmed says why; nothing it describes has changed.
    document.querySelector("#approval-instructions").textContent = decided
      ? "Your fresh passkey approval is recorded. Apply this exact change."
      : pending ? "Review the frozen change, then confirm it with your passkey."
      : projection.state === "applied" ? "This change has already been applied."
      : projection.state === "expired" ? "This draft expired before it was confirmed. Nothing changed; draft it again to make this change."
      : projection.state === "cancelled" ? "This draft was cancelled. Nothing changed."
      : projection.own_draft_unconfirmable
        ? "This is your own draft, but this installation now requires a second owner to approve every change, so you cannot confirm it and no approval link was sent. Nothing changes; it expires on " + expires + ". Ask another owner to draft this change."
      : ["expired", "rejected", "revoked"].includes(projection.approval_state)
        ? "This draft's approval is no longer open, so it cannot be confirmed. Nothing changed; draft it again to make this change."
      : "This draft is confirmed from the approval link sent to the owner who must confirm it.";
  }

  async function load() {
    const embedded = document.querySelector("#frozen-change");
    if (embedded) render(JSON.parse(embedded.textContent));
    if (token) {
      const located = await api.post("/approvals/locate", {token});
      if (!frozen) render(located);
      history.replaceState(null, "", root + "/review");
    }
  }

  confirm.addEventListener("click", async () => {
    confirm.disabled = true;
    status.textContent = decided ? "Applying the approved change…" : "Waiting for your passkey…";
    try {
      if (!decided) {
        const options = await api.post(root + "/approval-options", inPlace ? {} : {token});
        const assertion = await api.assertion(options);
        await api.post(root + "/approve", inPlace ? {assertion} : {token, assertion});
        decided = true;
        token = "";
        confirm.textContent = "Apply the approved change";
      }
      const result = await api.post(root + "/confirm", {});
      status.dataset.state = "applied";
      status.textContent = result.reauth_required
        ? "Change applied. Sign in again to continue."
        : frozen.change.changes.every(item => item.kind === "backend_credential")
          ? "1Password service-account token activated." : "Change applied.";
      confirm.hidden = true;
      document.querySelector("#approval-instructions").textContent = "This change has already been applied.";
      if (!result.reauth_required && frozen.change.changes.every(item => item.kind === "backend_credential")) {
        const link = document.createElement("a");
        link.href = "/onepassword/references/new";
        link.textContent = "Link a 1Password item";
        status.append(document.createTextNode(" "), link);
      }
      if (!result.reauth_required && result.runner_registrations && result.runner_registrations.length) {
        const section = document.createElement("section");
        section.id = "runner-registration-result";
        section.setAttribute("aria-label", "Runner registration");
        const heading = document.createElement("h2");
        heading.textContent = "Register your runner";
        const instructions = document.createElement("p");
        instructions.textContent = "Copy this one-time registration code now. It will not be shown again. The runner must register before it can receive jobs.";
        section.append(heading, instructions);
        for (const registration of result.runner_registrations) {
          const label = document.createElement("h3");
          label.textContent = registration.runner_id;
          const code = document.createElement("code");
          code.textContent = registration.registration_code;
          section.append(label, code);
        }
        status.after(section);
      }
      if (result.reauth_required) {
        // No protected result was returned, and no mutation is retried.
        const link = document.createElement("a");
        link.href = "/login?scope=" + encodeURIComponent(document.querySelector("[data-console-scope]").dataset.consoleScope);
        link.textContent = "Sign in with your passkey";
        status.append(document.createTextNode(" "), link);
      }
    } catch {
      if (token && actions && actions.hidden) {
        offerSignIn(inlineLogin());
        return;
      }
      status.dataset.state = decided ? "needs-review" : "pending";
      status.textContent = decided
        ? "Your approval is recorded. Reload this draft to check its status before trying again."
        : "The change was not approved. Check your sign-in and try your passkey again.";
      confirm.disabled = false;
    }
  });

  load().catch(() => {
    if (token && actions && actions.hidden) {
      offerSignIn(inlineLogin());
      return;
    }
    token = "";
    status.textContent = "This approval link is unavailable. Sign in, then reopen the link sent to you.";
    confirm.disabled = true;
  });
})();
